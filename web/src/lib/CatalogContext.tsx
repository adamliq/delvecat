import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { bundleOverride, Catalog, contentKey, defaultBundleUrl, fetchBundle, openLocalFiles, withContentKey } from "./catalog";
import { latest } from "./latest";
import { edgeCount, edgeStoreOf, rebundle } from "./edgeStore";
import { flowLater } from "./lineage";
import { riskLater, riskMap, useRiskMap, type Risk } from "./risk";
import { cutFrom, historyOn } from "./stacks";
import { IN_SPLUNK, fetchSplunkCatalog } from "./splunkSource";
import { lookupColumns } from "./lookups";
import { dataModelColumns } from "./dataModels";
import { schemaFields } from "./schema";
import { fieldName } from "./fieldLineage";
import { EntitySearch, FACETS, isBuiltinSetting } from "./search";
import { filterFacet } from "./tuning";
import { productOf, soarFacets } from "./soar";
import { isVendor } from "./insights";
import { roleCapabilities, userCapabilities } from "./capabilities";
import { propertyDefs, propertyFacets } from "./structured";
import { applyMicrosoftFindings } from "./microsoftCoverage";
import type { AzureDiagnostic } from "./azureDiagnostics";
import type { AzureTenantName } from "./azureTenants";
import type { AzureSubscriptionName } from "./azureSubscriptions";
import { withDeploymentServers } from "./deploymentServers";
import { stackServerRoles } from "./syslogServers";
import type { AllowlistEntry, AllowlistNote } from "./cloudAllowlist";
import type { IngestPipeline } from "./ingestPipelines";

/** The overlay code (imported Azure settings, names, pipelines and IP allow lists), loaded
 * once, the first time a catalog is opened, while it downloads. */
let overlaysLoading: Promise<typeof import("./catalogOverlays")> | undefined;
const overlays = () => {
  overlaysLoading ??= import("./catalogOverlays").catch((err: unknown) => {
    overlaysLoading = undefined; // a dropped download: try again next time
    throw err;
  });
  return overlaysLoading;
};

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
  /** The stack chosen while the pages still show the previous one (its view is being
   * prepared), else "". */
  switching?: string;
  /** Open a catalog from local files: true once it shows; false or undefined when it failed
   * (``openError`` says why, the catalog shown before stays) or a newer load replaced it. */
  openFiles: (files: File[]) => Promise<boolean | undefined>;
  /** Why the last catalog opened from files could not be read (the previous one stayed). */
  openError?: string | null;
  dismissOpenError?: () => void;
  /** Load the catalog again (after a build in the Splunk app). */
  reload: () => Promise<void>;
  /** Show these imported Azure diagnostic settings in the catalog (after an import or a
   * removal on the Build page), without loading it again. */
  showAzure?: (settings: AzureDiagnostic[]) => Promise<void>;
  /** The same for imported Azure tenant names. */
  showTenantNames?: (names: AzureTenantName[]) => Promise<void>;
  showSubscriptionNames?: (names: AzureSubscriptionName[]) => Promise<void>;
  /** The same for Splunk Cloud IP allow list entries and their descriptions. */
  showAllowlists?: (rows: AllowlistEntry[], notes: AllowlistNote[]) => Promise<void>;
  /** The same for imported Ingest Processor pipelines (the pipeline overview). */
  showPipelines?: (pipelines: IngestPipeline[]) => Promise<void>;
}

export const CatalogCtx = createContext<Ctx | null>(null);

const sourcetypeFieldNames = (catalog: Catalog, st: Entity) => schemaFields(catalog, st).map(fieldName);

function ready(bundle: CatalogBundle, origin: string, built?: Catalog, parentSearch?: EntitySearch): State {
  const catalog = built ?? new Catalog(bundle);
  // Microsoft cloud log gaps as findings on the Azure tenants (imported settings counted).
  if (catalog.ofType("azureTenant").length) applyMicrosoftFindings(catalog);
  // Worked out when the browser is idle after the page appears (seconds on large
  // catalogs); the "at risk" filter computes it at once if used before that.
  void riskLater(catalog);
  const stFields = new Map<string, string[]>();
  let risks: Map<string, Risk> | undefined;
  // Splunk's server roles, and syslog_server for a stack that read rsyslog files (as Servers shows).
  const serverRoles = stackServerRoles(bundle.instances, catalog);
  const search = new EntitySearch(bundle.entities, {
    ...propertyFacets(propertyDefs(bundle)),
    // A detection's filter macro as its Tuning block works it out (from lineage on an older catalog).
    filterMacro: (e) => filterFacet(e, catalog),
    // Roles and users by what they may do (their own and inherited capabilities).
    capability: (e) => {
      if (e.type === "user") return [...userCapabilities(catalog, e).keys()];
      if (e.type !== "role") return [];
      const caps = roleCapabilities(e);
      return [...caps.own, ...caps.inherited];
    },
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
      // The map once, not looked up (by catalog) for each of hundreds of thousands of objects.
      const r = (risks ??= riskMap(catalog)).get(e.id);
      return r ? [r.severity] : [];
    },
    // Objects by the roles of the server they are on (deployment_server, indexer...).
    serverRole: (e) => serverRoles.get(e.instance) ?? [],
    // SOAR objects under SOAR, as Home counts them.
    product: (e) => [productOf(e)],
    // SOAR: by label, asset, app and playbook state; unused assets and apps.
    ...soarFacets(catalog, FACETS.usage),
  }, parentSearch);
  // After the page appears: first the counts for browsing everything (under a second of idle
  // time at 300,000 objects, so opening Search soon after is quick), the findings and the
  // lineage flow (which object pages and Home walk), then the word index (seconds on large
  // catalogs; until then names, apps and descriptions are matched). One stack's search uses
  // the whole catalog's.
  // The risk map first, a slice at a time: the Risk filter needs it, and counting would
  // otherwise work it out in one go (hundreds of ms at 300,000 objects).
  search.planIndex();
  search.setPrerequisite((soon) => riskLater(catalog, soon));
  // The findings come from healthView (the advice chunk): loaded here, once the page is
  // showing, rather than with the first screen.
  void riskLater(catalog).then(() => search.browseInBackground(isBuiltinSetting)).then(() => import("./healthView").then((m) => m.findingsLater(catalog), () => undefined)).then(() => flowLater(catalog)).then(() => search.indexInBackground());
  return { status: "ready", catalog, search, origin };
}

const SCOPE_KEY = "delvecat.scope";
const AZURE_SHARED = new Set(["azureDiagnosticSetting", "azureDiagnosticCategory", "azureEventHub", "azureResourceGroup", "azureResourceType"]);

/** The catalog limited to one stack: its instance, objects, the relationships between them,
 * and its history (changes, findings fixed, build reports). The health trend, which builds
 * count for every stack together, is left out (it is not this stack's): see wholeCatalog. */
export function scopedBundle(b: CatalogBundle, instance: string): CatalogBundle {
  // Imported Azure diagnostic settings (and the categories, hubs, groups and types made from
  // them) describe Azure, not a stack: every stack's view keeps them.
  const entities = b.entities.filter((e) => e.instance === instance || AZURE_SHARED.has(e.type));
  const ids = new Set(entities.map((e) => e.id));
  // The relationships between this stack's objects, kept as numbers.
  const all = edgeStoreOf(b);
  const inside = Uint8Array.from(all.ids, (id) => (ids.has(id) ? 1 : 0));
  const history = historyOn(b, instance, ids);
  const scoped = rebundle(b, { ...history, instances: b.instances.filter((i) => i.id === instance), entities },
    all.filter((p) => inside[all.from[p]] === 1 && inside[all.to[p]] === 1));
  // Risk of the whole catalog: worked out again for one stack.
  delete scoped.riskTable;
  if (!("healthHistory" in history)) delete scoped.healthHistory;
  return withContentKey(cutFrom(scoped, b), contentKey(b));
}

/** The stack's name, for the message shown while its view is prepared. */
const stackName = (b: CatalogBundle, id: string) => b.instances.find((i) => i.id === id)?.name ?? id;

const pause = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export function CatalogProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>({ status: "loading" });
  const stateRef = useRef(state);
  useEffect(() => { stateRef.current = state; }, [state]);
  // Loads can overlap (a slow default catalog and one opened from files, reloads): only the
  // one started last may show its result, and starting one stops the downloads and reading
  // of the one before.
  const [startLoad] = useState(() => latest());
  const controller = useRef<AbortController | null>(null);
  const begin = useCallback(() => {
    controller.current?.abort();
    const c = new AbortController();
    controller.current = c;
    return { current: startLoad(), signal: c.signal };
  }, [startLoad]);
  useEffect(() => () => controller.current?.abort(), []);
  const [openError, setOpenError] = useState<string | null>(null);
  const dismissOpenError = useCallback(() => setOpenError(null), []);
  // The catalog as published, before the imported Azure diagnostic settings and tenant names
  // are added (Splunk app), with what was added.
  const published = useRef<{
    bundle: CatalogBundle; origin: string; azure: string; settings: AzureDiagnostic[]; tenants: string; names: AzureTenantName[]; subs: string; subNames: AzureSubscriptionName[];
    pipes: string; pipelines: IngestPipeline[];
    ips: string; ipRows: AllowlistEntry[]; ipNotes: AllowlistNote[];
  } | null>(null);

  /** Make a catalog that has been read ready, a part at a time (the page stays responsive
   * on large ones); true once it shows. */
  const prepareAndShow = useCallback(async (b: CatalogBundle, origin: string, current: () => boolean) => {
    if (!current()) return false;
    b = withDeploymentServers(b);
    // Show "Preparing" before the set-up (seconds on large catalogs).
    setState({ status: "loading", stage: `Preparing ${b.entities.length.toLocaleString()} objects and ${edgeCount(b).toLocaleString()} relationships…` });
    await pause(30);
    if (!current()) return false;
    const c = await Catalog.load(b);
    if (!current()) return false;
    setState(ready(b, origin, c));
    setOpenError(null);
    return true;
  }, []);

  // In the Splunk app: the catalog published to this Splunk's KV store; elsewhere a URL.
  const load = useCallback(() => {
    const { current, signal } = begin();
    const show = (s: State) => {
      if (current()) setState(s);
    };
    const fail = (err: Error) => show({ status: "error", message: err.message });
    const stage = (s: string) => show({ status: "loading", stage: s });
    const override = bundleOverride().url;
    if (IN_SPLUNK && !override) {
      // Without its code (a failed download) the catalog shows as published.
      const loadingOverlays = overlays().catch(() => null);
      return fetchSplunkCatalog(undefined, stage)
        .then(async (r) => {
          const o = r ? await loadingOverlays : null;
          if (r && !o) {
            published.current = null;
            await prepareAndShow(r.bundle, `published to Splunk ${r.pointer.publishedAt ?? ""}`.trim(), current);
            return;
          }
          if (r && o) {
            const { azureSignature, azureStore, tenantSignature, tenantStore, subscriptionSignature, subscriptionStore, allowlistSignature, allowlistStore, noteStore,
              pipelineSignature, pipelineStore, withAllowlists, withSubscriptionNames, withTenantNames, withAzureSettings, withIngestPipelines } = o;
            const origin = `published to Splunk ${r.pointer.publishedAt ?? ""}`.trim();
            // Imported Azure diagnostic settings join the catalog (none if they cannot be read).
            // Imported Azure tenant names name the catalog's tenants.
            return Promise.all([
              azureStore().list().catch(() => [] as AzureDiagnostic[]),
              tenantStore().list().catch(() => [] as AzureTenantName[]),
              pipelineStore().list().catch(() => [] as IngestPipeline[]),
              subscriptionStore().list().catch(() => [] as AzureSubscriptionName[]),
              allowlistStore().list().catch(() => [] as AllowlistEntry[]),
              noteStore().list().catch(() => [] as AllowlistNote[]),
            ]).then(([azure, names, pipelines, subNames, ipRows, ipNotes]) => {
              if (!current()) return undefined;
              published.current = {
                bundle: r.bundle, origin, azure: azureSignature(azure), settings: azure, tenants: tenantSignature(names), names, subs: subscriptionSignature(subNames), subNames,
                pipes: pipelineSignature(pipelines), pipelines,
                ips: allowlistSignature(ipRows, ipNotes), ipRows, ipNotes,
              };
              return prepareAndShow(withAllowlists(withSubscriptionNames(withTenantNames(withAzureSettings(withIngestPipelines(r.bundle, pipelines), azure), names), subNames), ipRows, ipNotes), origin, current).then(() => undefined);
            });
          }
          published.current = null;
          fail(
            new Error(
              "No catalog found. Either none has been published to this Splunk yet " +
                "(build it on the Build page, or see the app's README), or you need the delvecat_user role.",
            ),
          );
        })
        .catch(fail);
    }
    const url = defaultBundleUrl();
    const loadingOverlays = overlays().catch(() => null);
    return fetchBundle(url, stage, signal)
      // Pipelines imported next to it (ingest-pipelines.json) join it, as in the Splunk app.
      .then(async (b) => {
        const o = await loadingOverlays;
        if (!o) return prepareAndShow(b, url, current).then(() => undefined); // its code did not download
        const { fetchStaticAllowlists, fetchStaticAzure, fetchStaticPipelines, withAllowlists, withAzureSettings, withIngestPipelines } = o;
        // And Azure diagnostic settings next to it (azure-diagnostics.json), as if imported.
        // And Splunk Cloud IP allow list entries with their descriptions (ip-allowlists.csv).
        const [pipelines, azure, ips] = await Promise.all([
          fetchStaticPipelines(url, b.generatedAt ?? ""), fetchStaticAzure(url, b.generatedAt ?? ""), fetchStaticAllowlists(url, b.generatedAt ?? ""),
        ]);
        const withPipes = pipelines.length ? withIngestPipelines(b, pipelines) : b;
        const withAz = azure.length ? withAzureSettings(withPipes, azure) : withPipes;
        return prepareAndShow(ips.rows.length ? withAllowlists(withAz, ips.rows, ips.notes) : withAz, url, current).then(() => undefined);
      })
      .catch(fail);
  }, [begin, prepareAndShow]);

  useEffect(() => {
    void load();
  }, [load]);

  const reshow = useCallback(async (settings: AzureDiagnostic[] | null, names: AzureTenantName[] | null, pipelines: IngestPipeline[] | null = null, subNames: AzureSubscriptionName[] | null = null, ipAll: { rows: AllowlistEntry[]; notes: AllowlistNote[] } | null = null) => {
    const p = published.current;
    if (!p || stateRef.current.status !== "ready") return;
    const { azureSignature, tenantSignature, subscriptionSignature, pipelineSignature, allowlistSignature,
      withAllowlists, withSubscriptionNames, withTenantNames, withAzureSettings, withIngestPipelines } = await overlays();
    if (published.current !== p) return; // another catalog was opened meanwhile
    const azure = settings ? azureSignature(settings) : p.azure;
    const tenants = names ? tenantSignature(names) : p.tenants;
    const subs = subNames ? subscriptionSignature(subNames) : p.subs;
    const pipes = pipelines ? pipelineSignature(pipelines) : p.pipes;
    const ips = ipAll ? allowlistSignature(ipAll.rows, ipAll.notes) : p.ips;
    if (azure === p.azure && tenants === p.tenants && pipes === p.pipes && subs === p.subs && ips === p.ips) return;
    const ipRows = ipAll?.rows ?? p.ipRows;
    const ipNotes = ipAll?.notes ?? p.ipNotes;
    const nextSettings = settings ?? p.settings;
    const nextNames = names ?? p.names;
    const nextPipelines = pipelines ?? p.pipelines;
    const nextSubNames = subNames ?? p.subNames;
    const { current } = begin();
    const b = withDeploymentServers(withAllowlists(withSubscriptionNames(withTenantNames(withAzureSettings(withIngestPipelines(p.bundle, nextPipelines), nextSettings), nextNames), nextSubNames), ipRows, ipNotes));
    const c = await Catalog.load(b);
    if (!current()) return;
    Object.assign(p, { azure, tenants, pipes, subs, ips, ipRows, ipNotes, settings: nextSettings, names: nextNames, pipelines: nextPipelines, subNames: nextSubNames });
    setState(ready(b, p.origin, c));
  }, [begin]);
  const showAzure = useCallback((settings: AzureDiagnostic[]) => reshow(settings, null), [reshow]);
  const showTenantNames = useCallback((names: AzureTenantName[]) => reshow(null, names), [reshow]);
  const showPipelines = useCallback((pipelines: IngestPipeline[]) => reshow(null, null, pipelines), [reshow]);
  const showSubscriptionNames = useCallback((subNames: AzureSubscriptionName[]) => reshow(null, null, null, subNames), [reshow]);
  const showAllowlists = useCallback((rows: AllowlistEntry[], notes: AllowlistNote[]) => reshow(null, null, null, null, { rows, notes }), [reshow]);

  // Local files are parsed in the browser and never uploaded anywhere. While they are read
  // the page says so; if they cannot be read, the catalog shown before stays (with an error
  // banner), and with none before, the error is the page.
  const openFiles = useCallback(async (files: File[]) => {
    const before = stateRef.current;
    const { current, signal } = begin();
    setOpenError(null);
    try {
      setState({ status: "loading", stage: "Opening the catalog…" });
      published.current = null;
      const stage = (s: string) => { if (current()) setState({ status: "loading", stage: s }); };
      const { bundle, label } = await openLocalFiles(files, stage, signal);
      return await prepareAndShow(bundle, label, current);
    } catch (err) {
      if (!current()) return false;
      const message = (err as Error).message;
      if (before.status === "ready") {
        setState(before);
        setOpenError(message);
      } else {
        setState({ status: "error", message });
      }
      return false;
    }
  }, [begin, prepareAndShow]);

  // Limit every page to one stack (catalogs of several stacks); remembered per browser.
  const [scope, setScopeState] = useState<string>(() => {
    try { return localStorage.getItem(SCOPE_KEY) ?? ""; } catch { return ""; }
  });
  const setScope = useCallback((instance: string) => {
    setScopeState(instance);
    try { if (instance) localStorage.setItem(SCOPE_KEY, instance); else localStorage.removeItem(SCOPE_KEY); } catch { /* private mode */ }
  }, []);
  // The view of one stack is built after rendering, a part at a time (filtering millions of
  // relationships and preparing the result takes a while): until it is ready the pages keep
  // the previous stack's view ("switching"), or, with none, say what is being prepared.
  const applies = state.status === "ready" && !!scope && state.catalog.bundle.instances.length >= 2
    && state.catalog.bundle.instances.some((i) => i.id === scope);
  const [view, setView] = useState<{ from: State; scope: string; state: State } | null>(null);
  const [startScope] = useState(() => latest());
  useEffect(() => {
    const current = startScope();
    if (!applies || state.status !== "ready") return;
    let gone = false;
    const live = () => !gone && current();
    void (async () => {
      await pause(0); // the message first
      if (!live()) return;
      const b = scopedBundle(state.catalog.bundle, scope);
      await pause(0);
      if (!live()) return;
      const built = await Catalog.load(b);
      if (!live()) return;
      setView({ from: state, scope, state: ready(b, state.origin, built, state.search) });
    })();
    return () => { gone = true; };
  }, [applies, state, scope, startScope]);
  const preparing = useMemo<State | null>(
    () => (applies && state.status === "ready" ? { status: "loading", stage: `Preparing the stack ${stackName(state.catalog.bundle, scope)}…` } : null),
    [applies, state, scope],
  );
  let scoped: State = state;
  let effectiveScope = "";
  let switching = "";
  if (applies && preparing) {
    const kept = view && view.from === state ? view : null;
    if (kept) {
      scoped = kept.state;
      effectiveScope = kept.scope;
      switching = kept.scope !== scope ? scope : "";
    } else {
      scoped = preparing;
      effectiveScope = scope;
    }
  }

  const value = useMemo(
    () => ({ state: scoped, full: state, scope: effectiveScope, setScope, switching, openFiles, openError, dismissOpenError, reload: load, showAzure, showTenantNames, showSubscriptionNames, showPipelines, showAllowlists }),
    [scoped, state, effectiveScope, setScope, switching, openFiles, openError, dismissOpenError, load, showAzure, showTenantNames, showSubscriptionNames, showPipelines, showAllowlists],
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
