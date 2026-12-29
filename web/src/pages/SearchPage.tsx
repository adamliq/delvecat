import { StackTag } from "../components/StackTag";
import { byLabel } from "../lib/alpha";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import type { Entity, EntityType, Product } from "../generated/catalog";
import { Link } from "react-router-dom";
import { DataTable } from "../components/DataTable";
import { EntityRow, Highlight } from "../components/EntityBits";
import { propLabel } from "../lib/propertyFormat";
import { effectiveDescription, owners } from "../lib/annotate";
import { entityPath } from "../lib/routes";
import { StatusLabel } from "../components/StatusLabel";
import { useCatalog } from "../lib/CatalogContext";
import { plural, PRODUCT_LABELS, pluralTypeLabel, TYPE_GROUPS, splTitleClass, typeGroup, typeLabel } from "../lib/labels";
import { isBuiltinSetting, matchSnippet, SETTING_TYPES, TEXT_FILTERS, type Facet, type Filters, type Match, type SearchResult, type Sort, type TextFilters, useSearchReady } from "../lib/search";
import { exportFileName, resultHeader, resultRow } from "../lib/exportResults";
import { downloadCsvRows } from "../lib/health";
import { riskMap } from "../lib/risk";
import { label, propertyDefs } from "../lib/structured";
import { useHistoryParams } from "../lib/urlState";
import type { Catalog } from "../lib/catalog";
import { useNarrow } from "../components/NavParts";

const PAGE = 50;
/** "Show all" while the list stays quick to draw; beyond, steps of BIG_STEP. */
const SHOW_ALL_MAX = 2000;
const BIG_STEP = 1000;
const FACET_PREVIEW = 8;
const SORTS: Sort[] = ["relevance", "name", "type", "updated", "problems", "used"];
/** Opened, a long list of values is drawn this many at a time (find reaches every one). */
const FACET_STEP = 200;

export const FACET_TITLES: Record<string, string> = {
  type: "Type",
  product: "Product",
  instance: "Instance",
  app: "App",
  domain: "Domain",
  dataProduct: "Data product",
  owner: "Owner",
  tag: "Tag",
  classification: "Classification",
  term: "Glossary term",
  sharing: "Sharing",
  status: "Status",
  documented: "Has description",
  issue: "Search issues",
  missing: "Missing required property",
  risk: "At risk from upstream problems",
  quality: "Data quality",
  health: "Health",
  sensitivity: "Sensitivity",
  usage: "Usage",
  origin: "Origin",
  field: "Has field",
  command: "Runs command",
  riskObject: "Risk object type",
  threatObject: "Threat object type",
  riskScore: "Risk score",
  rbaRole: "RBA role",
  searchRole: "Search role",
  drilldown: "Drilldown",
  drilldownName: "Drilldown name",
  detectionType: "Detection type",
  filterMacro: "Filter macro",
  analyticStory: "Analytic story",
  runFrom: "Ad-hoc search run from",
  inputType: "Input type",
  authMethod: "Authentication method",
  serverRole: "Server role",
  microsoftService: "Microsoft service",
  microsoftAddOn: "Microsoft add-on",
  azureSubscription: "Azure subscription",
  azureStatus: "Azure event hub status",
  azureResource: "Azure resource",
  allowlistFeature: "IP allow list feature",
  allowlistFrom: "IP allow list entry from",
  playbookType: "Playbook type",
  playbookTrigger: "Playbook trigger",
  playbookRepository: "Playbook repository",
  playbookState: "Playbook state",
  soarLabel: "SOAR label",
  soarAsset: "SOAR asset",
  soarApp: "SOAR app",
  capability: "Has capability",
};

/** Names the facets and their values are shown with: worked out once per catalog. */
interface Names {
  instances: Record<string, string>;
  properties: Record<string, string>;
  /** Input type -> its modular input's title ("mscs_azure_event_hub" -> "Azure Event Hub"). */
  inputs: Record<string, string>;
}

function namesOf(catalog: Catalog): Names {
  const inputs: Record<string, string> = {};
  for (const e of catalog.ofType("input")) {
    const p = e.properties as { kind?: string; modularInputTitle?: string } | undefined;
    if (p?.kind && p.modularInputTitle && !inputs[p.kind]) inputs[p.kind] = p.modularInputTitle;
  }
  return {
    instances: Object.fromEntries(catalog.bundle.instances.map((i) => [i.id, i.name])),
    properties: Object.fromEntries(propertyDefs(catalog.bundle).map((d) => [d.id, label(d)])),
    inputs,
  };
}

const facetTitle = (names: Names, f: Facet): string => FACET_TITLES[f] ?? names.properties[f.replace(/^p\./, "")] ?? f;

function valueLabel(names: Names, facet: Facet, value: string): string {
  if (facet === "instance") return names.instances[value] ?? value;
  if (facet === "missing") return names.properties[value] ?? value;
  if (facet === "inputType") return names.inputs[value] ? `${names.inputs[value]} (${value})` : value;
  if (facet === "risk") return value === "critical" ? "Critical" : "Warning";
  if (facet === "type") return pluralTypeLabel(value as EntityType);
  if (facet === "product") return PRODUCT_LABELS[value as Product] ?? value;
  if (facet === "health") return HEALTH_WORDS[value] ?? value;
  if (value === "yes" || value === "no") return value === "yes" ? "Yes" : "No";
  return value;
}

const HEALTH_WORDS: Record<string, string> = { critical: "Critical", warning: "Warning", ok: "OK" };
const STATUS_RANK: Record<string, number> = { critical: 0, warning: 1, ok: 2 };
/** Health and risk values in order of severity, not of count; marked with their icon. */
const SEVERITY_FACETS = new Set<string>(["health", "risk"]);
const STATUS_MARK: Record<string, [string, string]> = { critical: ["✕", "status-critical"], warning: ["!", "status-warning"], ok: ["✓", "status-good"] };

/** Type values grouped by area, in the order of TYPE_GROUPS; "Other" last. */
function groupTypes(entries: [string, number][]): [string, [string, number][]][] {
  const order = [...TYPE_GROUPS.map(([g]) => g), "Other"];
  const groups = new Map<string, [string, number][]>();
  for (const e of entries) {
    const g = typeGroup(e[0]);
    groups.set(g, [...(groups.get(g) ?? []), e]);
  }
  return order.filter((g) => groups.has(g)).map((g) => [g, groups.get(g)!]);
}

/** The filters open at the top of the sidebar; every other one is under "More filters". */
export const CORE_FACETS = new Set<string>(["type", "product", "instance", "app", "domain", "owner", "health", "documented"]);
/** "More filters" by area, the areas and the filters in each in alphabetical order. Structured
 * properties (p.…) are Governance; a filter not named here is under Other, last. */
const MORE_GROUPS: [string, string[]][] = [
  ["Data quality and usage", ["issue", "missing", "quality", "risk", "usage"]],
  ["Detections and searches", ["analyticStory", "command", "detectionType", "drilldown", "drilldownName", "filterMacro", "rbaRole", "riskObject", "riskScore", "runFrom", "searchRole", "threatObject"]],
  ["Governance", ["classification", "dataProduct", "sensitivity", "sharing", "status", "tag", "term"]],
  ["Microsoft and Azure", ["azureResource", "azureStatus", "azureSubscription", "microsoftAddOn", "microsoftService"]],
  ["Platform and data", ["allowlistFeature", "allowlistFrom", "authMethod", "capability", "field", "inputType", "origin", "serverRole"]],
  ["SOAR", ["playbookRepository", "playbookState", "playbookTrigger", "playbookType", "soarApp", "soarAsset", "soarLabel"]],
];
const MORE_GROUP_OF = new Map(MORE_GROUPS.flatMap(([g, fs]) => fs.map((f) => [f, g] as const)));
export const moreGroupOf = (f: string): string => MORE_GROUP_OF.get(f) ?? (f.startsWith("p.") ? "Governance" : "Other");

/** Filters in their areas: areas in MORE_GROUPS order (Other last), each alphabetical by title. */
export function groupMore<F extends string>(facets: F[], title: (f: F) => string): [string, F[]][] {
  const order = [...MORE_GROUPS.map(([g]) => g), "Other"];
  const by = new Map<string, F[]>();
  for (const f of facets) by.set(moreGroupOf(f), [...(by.get(moreGroupOf(f)) ?? []), f]);
  return order.filter((g) => by.has(g)).map((g) => [g, byLabel(by.get(g)!, title)]);
}

/** A filter with more values than this offers a box to find one. */
const FACET_FIND = 20;
/** More than this many folded filters get a box to find one by name. */
const MORE_FIND = 8;

/** With no results: how many each filter (or the search words, or the next-steps text) would
 * give if dropped, every other one still in force; those that give some, most first. At most
 * `max` are tried, so a large catalog stays quick. */
export function relaxations(
  count: (q: string, filters: Filters, texts: TextFilters) => number, q: string, filters: Filters, max = 6, texts: TextFilters = {},
): { drop: "q" | "steps" | Facet; n: number }[] {
  const tries: ("q" | "steps" | Facet)[] = [...(q ? ["q" as const] : []), ...(texts.steps ? ["steps" as const] : []), ...(Object.keys(filters) as Facet[]).filter((f) => filters[f]?.length)];
  return tries.slice(0, max)
    .map((drop) => ({
      drop,
      n: drop === "q" ? count("", filters, texts)
        : drop === "steps" ? count(q, filters, {})
          : count(q, Object.fromEntries(Object.entries(filters).filter(([f]) => f !== drop)), texts),
    }))
    .filter((r) => r.n > 0)
    .sort((a, b) => b.n - a.n);
}

/** One row per object across stacks: results with the same type, app and name (any case)
 * as an earlier one are listed with it, in the order the first of them came. */
export function combineStacks(results: Entity[]): { entity: Entity; also: Entity[] }[] {
  const rows: { entity: Entity; also: Entity[] }[] = [];
  const at = new Map<string, number>();
  for (const e of results) {
    const key = `${e.type}\u0000${e.app ?? ""}\u0000${e.name.toLowerCase()}`;
    const i = at.get(key);
    if (i === undefined) { at.set(key, rows.length); rows.push({ entity: e, also: [] }); }
    else if (rows[i].entity.instance !== e.instance && !rows[i].also.some((o) => o.instance === e.instance)) rows[i].also.push(e);
    else rows.push({ entity: e, also: [] }); // two of one name in one stack: both kept
  }
  return rows;
}

/** "Has description" has only two answers: a three-way switch, not a list to tick. */
function DescribedToggle({ counts, selected, onSet }: { counts?: Map<string, number>; selected: string[]; onSet: (value: string) => void }) {
  const value = selected.length === 1 ? selected[0] : "";
  const n = (v: string) => (counts?.get(v) ?? 0).toLocaleString();
  // Each name starts with the words shown (WCAG 2.5.3: a voice user says what they see).
  const choices: [string, ReactNode, string][] = [
    ["", "Any", "Any: any description or none"],
    ["yes", <>With <span className="seg-n">{n("yes")}</span></>, `With ${n("yes")}: with a description`],
    ["no", <>Without <span className="seg-n">{n("no")}</span></>, `Without ${n("no")}: without a description`],
  ];
  return (
    <fieldset className="facet">
      <legend><span>Description</span></legend>
      <div className="seg facet-seg" role="group" aria-label="Description">
        {choices.map(([v, l, full]) => (
          <button key={v || "any"} type="button" className={value === v ? "active" : undefined} aria-pressed={value === v} aria-label={full} title={full} onClick={() => onSet(v)}>{l}</button>
        ))}
      </div>
    </fieldset>
  );
}

/** Whether a filter can narrow the results: not when every result has its one value. */
export function facetUseful(counts: Map<string, number> | undefined, selected: string[], resultCount: number): boolean {
  if (selected.length) return true;
  if (!counts?.size) return false;
  if (counts.size === 1 && [...counts.values()][0] >= resultCount) return false;
  return true;
}

function FacetBox({ facet, counts, selected, names, onToggle, onClear }: {
  facet: Facet;
  counts: Map<string, number>;
  selected: string[];
  names: Names;
  onToggle: (value: string) => void;
  onClear: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [find, setFind] = useState("");
  const [upTo, setUpTo] = useState(FACET_STEP);
  // Values in alphabetical order of what they are called (severities keep their rank).
  const ordered = useMemo(() => (SEVERITY_FACETS.has(facet) ? counts
    : new Map(byLabel([...counts], ([v]) => valueLabel(names, facet, v)))), [counts, facet, names]);
  // Keep selected values visible even when their count drops to zero.
  const gone = selected.filter((s) => !counts.has(s));
  const total = counts.size + gone.length;
  if (!total) return null;
  const needle = open ? find.trim().toLowerCase() : "";
  const fits = (value: string) => !needle || valueLabel(names, facet, value).toLowerCase().includes(needle) || value.toLowerCase().includes(needle);
  // Closed, only the first few are shown: take those without copying every value.
  const entries: [string, number][] = [];
  const most = open ? upTo : FACET_PREVIEW;
  let fitting = 0;
  for (const e of ordered) {
    if (!fits(e[0])) continue;
    if (entries.length < most) entries.push(e);
    else if (!open) break;
    fitting++;
  }
  // Folded, a selected value past the first few is still shown, so it can be unticked here.
  if (SEVERITY_FACETS.has(facet)) entries.sort((a, b) => (STATUS_RANK[a[0]] ?? 3) - (STATUS_RANK[b[0]] ?? 3));
  const listed = open ? Math.min(fitting, upTo) : entries.length;
  if (fitting > entries.length || !open) for (const v of selected) if (counts.has(v) && !entries.some(([x]) => x === v)) entries.push([v, counts.get(v)!]);
  // A ticked value with no results left is listed too, folded or not, so it can be unticked.
  for (const s of gone) if (fits(s)) entries.push([s, 0]);
  const title = facetTitle(names, facet);
  return (
    <fieldset className="facet">
      <legend>
        <span>{title}</span>
        {selected.length > 0 && (
          <button type="button" className="link-btn facet-clear" onClick={onClear} aria-label={`Clear ${title}: ${plural(selected.length, "value")} ticked`}>
            Clear
          </button>
        )}
      </legend>
      {open && total > FACET_FIND && (
        <input type="search" className="facet-find" placeholder={`Find in ${total.toLocaleString()}`} aria-label={`Find a value of ${title}`}
          value={find} onChange={(e) => setFind(e.target.value)} />
      )}
      {(facet === "type" && open ? groupTypes(entries) : [["", entries] as [string, [string, number][]]]).map(([group, items]) => (
        <div key={group || "all"} className={group ? "facet-group" : undefined}>
          {group && <div className="facet-group-title">{group}</div>}
          {items.map(([value, n]) => (
            <label key={value} className={`facet-option${selected.includes(value) ? " is-selected" : ""}${n ? "" : " is-empty"}`}>
              <input type="checkbox" checked={selected.includes(value)} onChange={() => onToggle(value)} />
              <span className="facet-label">
                {SEVERITY_FACETS.has(facet) && STATUS_MARK[value] && <span className={`facet-mark ${STATUS_MARK[value][1]}`} aria-hidden="true">{STATUS_MARK[value][0]}</span>}
                {valueLabel(names, facet, value)}
              </span>
              <span className="facet-count">{n.toLocaleString()}</span>
            </label>
          ))}
        </div>
      ))}
      {needle && !entries.length && <p className="muted small">No value contains “{find.trim()}”.</p>}
      {open && fitting > listed && (
        <button type="button" className="link-btn facet-more" onClick={() => setUpTo(upTo + FACET_STEP)}>
          Show {Math.min(FACET_STEP, fitting - listed).toLocaleString()} more of {fitting.toLocaleString()}
        </button>
      )}
      {total > FACET_PREVIEW && (
        <button type="button" className="link-btn facet-more" aria-expanded={open} onClick={() => { setOpen(!open); setFind(""); setUpTo(FACET_STEP); }}>
          {open ? "Show fewer" : `Show all ${total.toLocaleString()}`}
        </button>
      )}
    </fieldset>
  );
}

/** Results as a compact sortable table, to scan many at once: the search words marked, as
 * in the list, and where each matched when that was not its name or description. */
function ResultTable({ results, instances, matches, also }: { results: Entity[]; instances: Record<string, string>; matches: Map<string, Match>; also?: Map<string, Entity[]> }) {
  const many = Object.keys(instances).length > 1;
  const terms = (e: Entity) => matches.get(e.id)?.terms;
  const snippets = matches.size > 0;
  // A column empty in every row says nothing.
  const described = useMemo(() => results.some((e) => effectiveDescription(e)), [results]);
  return (
    <DataTable
      rows={results}
      rowKey={(e) => e.id}
      limit={100}
      className="mini-table result-table"
      columns={[
        { label: "Type", className: "rt-type", value: (e) => typeLabel(e.type) },
        { label: "Name", className: "rt-name", value: (e) => e.displayName ?? e.name, render: (e) => <><Link to={entityPath(e.id)} state={{ from: window.location.hash.replace(/^#/, "") || "/" }} className={splTitleClass(e)}><Highlight text={e.displayName ?? e.name} terms={terms(e)} /></Link><StackTag instance={e.instance} /></> },
        ...(many ? [{ label: "Stack", className: "rt-inst", value: (e: Entity) => [e, ...(also?.get(e.id) ?? [])].map((x) => instances[x.instance] ?? x.instance).join(", ") }] : []),
        { label: "App", className: "rt-app", value: (e) => e.app ?? "" },
        { label: "Owner", value: (e) => owners(e).join(", ") || e.owner || "" },
        // Sorted by severity (critical first), not by the words' alphabetical order.
        { label: "Health", className: "rt-nowrap", value: (e) => (e.health ? STATUS_RANK[e.health.status] : undefined), csv: (e) => e.health?.status ?? "", render: (e) => (e.health ? <StatusLabel status={e.health.status} /> : <span className="muted">—</span>) },
        { label: "Updated", className: "rt-nowrap", value: (e) => e.updatedAt ?? "", render: (e) => (e.updatedAt ? new Date(e.updatedAt).toLocaleDateString() : "—") },
        ...(described ? [{ label: "Description", className: "rt-desc", value: (e: Entity) => effectiveDescription(e) ?? "", render: (e: Entity) => <span className="clamp-2"><Highlight text={effectiveDescription(e) ?? ""} terms={terms(e)} /></span> }] : []),
        ...(snippets ? [{
          label: "Matched",
          value: (e: Entity) => matchSnippet(e, matches.get(e.id))?.text ?? "",
          render: (e: Entity) => {
            const sn = matchSnippet(e, matches.get(e.id));
            return sn?.text ? <span className="small"><span className="muted">{sn.key ? propLabel(sn.key) : sn.where}: </span><Highlight text={sn.text} terms={terms(e)} /></span> : null;
          },
        }] : []),
      ]}
    />
  );
}

export function SearchPage() {
  const { search, catalog } = useCatalog();
  const names = useMemo(() => namesOf(catalog), [catalog]);
  // One filter panel: in the sidebar on wide screens, folded above the results on narrow ones.
  const narrow = useNarrow("(max-width: 800px)");
  const FACET_NAMES = search.facetNames;
  const [params, setParams] = useHistoryParams();
  // How many rows are shown belongs to one search: a new query, filter or sort (from this page,
  // the header or a link) starts again at PAGE; switching List and Table keeps it.
  const listKey = [...params.entries()].filter(([k]) => k !== "view").map(([k, v]) => `${k}=${v}`).join("&");
  const [shown, setShown] = useState({ key: listKey, n: PAGE });
  const limit = shown.key === listKey ? shown.n : PAGE;
  const setLimit = (n: number) => setShown({ key: listKey, n });
  const [moreOpen, setMoreOpen] = useState(false);
  const [moreFind, setMoreFind] = useState("");
  const mobileFilters = useRef<HTMLDetailsElement>(null);
  // Padding is not part of the search: "  " browses everything.
  const q = (params.get("q") ?? "").trim();
  // An unknown sort, or Name with no search words (relevance is by name then), is the default.
  const rawSort = params.get("sort");
  const sort: Sort = rawSort && SORTS.includes(rawSort as Sort) && !(rawSort === "name" && !q) ? (rawSort as Sort) : "relevance";
  const filters: Filters = useMemo(() => {
    const f: Filters = {};
    for (const name of FACET_NAMES) {
      const values = params.getAll(name);
      if (values.length) f[name] = values;
    }
    return f;
  }, [params, FACET_NAMES]);
  // Text filters: ES next steps containing a word or phrase.
  const stepsText = params.get("steps") ?? "";
  const texts: TextFilters = useMemo(() => (stepsText.trim() ? { steps: stepsText } : {}), [stepsText]);
  // Offered when some object has next steps (or the filter is in use).
  const hasSteps = useMemo(() => !!stepsText || catalog.bundle.entities.some((e) => TEXT_FILTERS.steps(e)), [catalog, stepsText]);
  const [stepsDraft, setStepsDraft] = useState(stepsText);
  useEffect(() => setStepsDraft(stepsText), [stepsText]);

  // Built-in time ranges, chart types and settings stay out unless asked for: a type or
  // origin filter, or "show built-in settings".
  const showsSettings = (f: Filters) => params.has("settings") || Boolean(f.origin?.length) || (f.type ?? []).some((t) => SETTING_TYPES.has(t));
  const showSettings = showsSettings(filters);
  const indexReady = useSearchReady(search); // search again once full-text search is ready
  // One pass: the results, their counts, and how many built-in settings were left out.
  const hide = showSettings ? undefined : isBuiltinSetting;
  // Everything, before it has been counted in the background (Search opened right after
  // loading a large catalog): count it in short slices, the page responding, then list it.
  const counting = search.isEverything(q, filters, sort, texts) && !search.browseReady(hide);
  const [, setCounted] = useState(0);
  useEffect(() => {
    if (!counting) return;
    let live = true;
    void search.browseInBackground(hide, true).then(() => live && setCounted((n) => n + 1));
    return () => { live = false; };
  }, [search, hide, counting]);
  const { results, facets, matches, partial, hidden: hiddenSettings } = useMemo(
    (): SearchResult => (counting
      ? { results: [], facets: Object.fromEntries(search.facetNames.map((f) => [f, new Map()])) as SearchResult["facets"], matches: new Map(), hidden: 0 }
      : search.query(q, filters, sort, hide, texts)),
    // indexReady: search again once the full-text index has been built.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [search, q, filters, sort, hide, indexReady, counting, texts],
  );
  const view = params.get("view") === "table" ? "table" : "list";
  const multiStack = catalog.bundle.instances.length > 1;
  const combine = multiStack && params.has("combine");
  const combined = useMemo(() => (combine ? combineStacks(results) : null), [combine, results]);
  const rows = useMemo(() => combined ?? results.map((entity) => ({ entity, also: [] as Entity[] })), [combined, results]);
  const activeCount = Object.values(filters).reduce((n, v) => n + (v?.length ?? 0), 0) + (texts.steps ? 1 : 0);
  // Nothing found: which one filter, or the search words, to drop for some results.
  const relax = useMemo(
    () => (counting || results.length || !activeCount ? [] : relaxations(
      // Counted as that page would list them: built-in settings hidden unless its filters show them.
      (q2, f2, t2) => search.query(q2, f2, sort, showsSettings(f2) ? undefined : isBuiltinSetting, t2).results.length, q, filters, 6, texts)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [results, counting],
  );

  const update = (fn: (next: URLSearchParams) => void) => {
    const next = new URLSearchParams(params);
    fn(next);
    setParams(next);
  };
  const toggle = (facet: Facet, value: string) =>
    update((next) => {
      const values = next.getAll(facet);
      next.delete(facet);
      const updated = values.includes(value) ? values.filter((v) => v !== value) : [...values, value];
      updated.forEach((v) => next.append(facet, v));
    });
  // Written a few thousand rows at a time, so a large catalog's file does not freeze the page.
  const [exporting, setExporting] = useState(false);
  const exportCsv = async () => {
    const ctx = { instanceNames: names.instances, defs: propertyDefs(catalog.bundle), risk: riskMap(catalog), baseUrl: window.location.href.split("#")[0] };
    setExporting(true);
    try {
      await downloadCsvRows(exportFileName(q), resultHeader(ctx), results, (e) => resultRow(e, ctx));
    } finally {
      setExporting(false);
    }
  };
  const clearAll = () => update((next) => { FACET_NAMES.forEach((f) => next.delete(f)); next.delete("q"); next.delete("steps"); });
  const setSteps = (v: string) => update((next) => { if (v.trim()) next.set("steps", v.trim()); else next.delete("steps"); });

  // Filters that could narrow these results: the core ones open, the rest folded.
  const useful = FACET_NAMES.filter((f) => facetUseful(facets[f], filters[f] ?? [], results.length));
  const core = useful.filter((f) => CORE_FACETS.has(f));
  const more = useful.filter((f) => !CORE_FACETS.has(f));
  // Many more filters: find one by name; one in use always stays.
  const moreNeedle = more.length > MORE_FIND ? moreFind.trim().toLowerCase() : "";
  const moreShown = moreNeedle ? more.filter((f) => filters[f]?.length || facetTitle(names, f).toLowerCase().includes(moreNeedle)) : more;
  const moreActive = more.reduce((n, f) => n + (filters[f]?.length ?? 0), 0);
  const box = (f: Facet) => f === "documented"
    ? <DescribedToggle key={f} counts={facets[f]} selected={filters[f] ?? []} onSet={(v) => update((next) => { next.delete(f); if (v) next.set(f, v); })} />
    : <FacetBox key={f} facet={f} counts={facets[f]} selected={filters[f] ?? []} names={names} onToggle={(v) => toggle(f, v)}
    onClear={() => update((next) => next.delete(f))} />;
  // A detection's ES next steps (action.notable.param.next_steps) that contain these words.
  // Only with results to narrow (or a phrase typed): on an empty page it reads as nonsense.
  const stepsBox = hasSteps && (results.length > 0 || !!stepsText) && (
    <fieldset className="facet">
      <legend><span>Next steps contain</span></legend>
      <form onSubmit={(e) => { e.preventDefault(); setSteps(stepsDraft); }}>
        <input type="search" className="facet-find" placeholder="a word or phrase, then Enter" aria-label="Show detections whose next steps contain"
          value={stepsDraft} onChange={(e) => { setStepsDraft(e.target.value); if (!e.target.value) setSteps(""); }}
          onBlur={() => stepsDraft.trim() !== stepsText && setSteps(stepsDraft)} />
      </form>
    </fieldset>
  );
  // Every filter ticked or typed in the sidebar; the search text (its own chip) stays.
  const clearFilters = () => update((next) => { FACET_NAMES.forEach((f) => next.delete(f)); next.delete("steps"); });
  const facetPanel = (
    <div className="facets">
      {core.map(box)}
      {stepsBox}
      {more.length > 0 && (
        // A filter in use keeps "More filters" open.
        <details className="more-filters" open={moreOpen || moreActive > 0}
          onToggle={(e) => setMoreOpen((e.currentTarget as HTMLDetailsElement).open)}>
          <summary>More filters ({more.length}){moreActive ? ` · ${moreActive} in use` : ""}</summary>
          {more.length > MORE_FIND && (
            <input type="search" className="facet-find" placeholder={`Find a filter in ${more.length}`} aria-label="Find a filter by name"
              value={moreFind} onChange={(e) => setMoreFind(e.target.value)} />
          )}
          {/* Folded, its filters are not drawn: every result change would redraw them all. */}
          {(moreOpen || moreActive > 0) && groupMore(moreShown, (f) => facetTitle(names, f)).map(([group, fs]) => (
            <section key={group} className="more-group" aria-label={group}>
              <h3 className="more-group-title">{group}</h3>
              <div className="facets">{fs.map(box)}</div>
            </section>
          ))}
          {moreNeedle && !moreShown.length && <p className="muted small">No filter is named like “{moreFind.trim()}”.</p>}
        </details>
      )}
    </div>
  );

  return (
    <div className="search-layout">
      <aside className="search-sidebar">
        {narrow ? (
        <details className="facets-mobile" ref={mobileFilters}>
          <summary>Filters{activeCount ? ` (${activeCount})` : ""}</summary>
          {facetPanel}
          {/* The results are under this tall panel: close it and go to them. */}
          <div className="facets-mobile-done">
            <button type="button" className="btn btn-primary" onClick={() => {
              if (mobileFilters.current) mobileFilters.current.open = false;
              const h1 = document.querySelector<HTMLElement>("main h1");
              h1?.setAttribute("tabindex", "-1");
              h1?.scrollIntoView({ block: "start" });
              h1?.focus({ preventScroll: true });
            }}>
              Show {plural(results.length, "result")}
            </button>
            {activeCount > 0 && <button type="button" className="btn" onClick={clearFilters}>Clear filters ({activeCount})</button>}
          </div>
        </details>
        ) : <div className="facets-desktop">{facetPanel}</div>}
      </aside>
      <div className="stack search-main">
        <h1>{q ? <>Results for “{q}”</> : "Browse the catalog"}</h1>
        {(activeCount > 0 || q) && (
          <div className="active-filters">
            {q && (
              <button type="button" className="chip chip-remove" onClick={() => update((next) => next.delete("q"))}
                aria-label={`Search: ${q}, remove`}>
                Search: {q} ×
              </button>
            )}
            {FACET_NAMES.flatMap((f) =>
              (filters[f] ?? []).map((v) => (
                <button key={`${f}:${v}`} type="button" className="chip chip-remove" onClick={() => toggle(f, v)}
                  aria-label={`${facetTitle(names, f)}: ${valueLabel(names, f, v)}, remove filter`}>
                  {facetTitle(names, f)}: {valueLabel(names, f, v)} ×
                </button>
              )),
            )}
            {texts.steps && (
              <button type="button" className="chip chip-remove" onClick={() => update((next) => next.delete("steps"))}
                aria-label={`Next steps contain: ${texts.steps}, remove filter`}>
                Next steps contain: {texts.steps} ×
              </button>
            )}
            {activeCount > 0 && q && <button type="button" className="link-btn" onClick={clearFilters} title="Untick every filter (the search stays)">Clear filters</button>}
            {activeCount > 0 && <button type="button" className="link-btn" onClick={clearAll}>Clear all</button>}
          </div>
        )}
        <div className="results-bar">
          <span className="muted" aria-live="polite">
            {plural(results.length, "result")}
            {combined && <> · {plural(combined.length, "object")} across stacks</>}
            {view === "list" && rows.length > limit && <> · showing {limit.toLocaleString()}</>}
            {params.has("settings")
              ? <> · built-in settings shown <button type="button" className="link-btn small" onClick={() => update((n) => n.delete("settings"))}>Hide them</button></>
              : hiddenSettings > 0 && <> · <span title="Built-in time ranges, chart types and settings">{hiddenSettings.toLocaleString()} built-in settings hidden</span> <button type="button" className="link-btn small" onClick={() => update((n) => n.set("settings", "1"))}>Show them</button></>}
            {partial && <span className="muted small" role="status"> · full-text search is still being prepared: these match names, apps and descriptions; the list updates when it is ready</span>}
          </span>
          <div className="results-actions">
            <button type="button" className="btn btn-small" onClick={() => void exportCsv()} disabled={!results.length || exporting}
              title="Every result, with annotations, health and structured properties">
              {exporting ? "Preparing CSV…" : "Download CSV"}
            </button>
            {multiStack && (
              <label className="sort" title="The same object (type, app and name) in several stacks, on one row">
                <input type="checkbox" checked={combine} onChange={(e) => update((next) => (e.target.checked ? next.set("combine", "1") : next.delete("combine")))} /> One row per object
              </label>
            )}
            <div className="seg" role="group" aria-label="View">
              {(["list", "table"] as const).map((v) => (
                <button key={v} type="button" className={view === v ? "active" : undefined} aria-pressed={view === v}
                  onClick={() => update((next) => (v === "list" ? next.delete("view") : next.set("view", v)))}>
                  {v === "list" ? "List" : "Table"}
                </button>
              ))}
            </div>
            <label className="sort">
              Sort
              <select value={sort} onChange={(e) => update((next) => next.set("sort", e.target.value))}>
                <option value="relevance">{q ? "Relevance" : "Name"}</option>
                {/* Without a query, relevance already sorts by name: one "Name", not two. */}
                {q && <option value="name">Name</option>}
                <option value="type">Type</option>
                <option value="updated">Recently updated in Splunk</option>
                <option value="problems">Problems first</option>
                <option value="used">Most used</option>
              </select>
            </label>
          </div>
        </div>
        {counting ? (
          <p className="muted" role="status">Counting {catalog.entities.length.toLocaleString()} objects for the filters…</p>
        ) : results.length === 0 ? (
          <div className="empty-results" role="status">
            <p className="muted">
              No objects match{q ? <> “{q}”</> : null}{activeCount ? " with these filters" : ""}.
              {/* Filters only: the search words stay, as with "Clear filters" above. */}
              {activeCount > 0 && <>{" "}<button type="button" className="link-btn" onClick={clearFilters}>Clear all filters</button></>}
              {hiddenSettings > 0 && <>{" "}<button type="button" className="link-btn" onClick={() => update((n) => n.set("settings", "1"))}>Show built-in settings</button></>}
            </p>
            {relax.length > 0 && (
              <>
                <p className="muted small">Remove one to see results:</p>
                <ul className="relax-list">
                  {relax.map(({ drop, n }) => {
                    const what = drop === "q" ? `the search “${q}”` : drop === "steps" ? `Next steps contain: “${texts.steps}”` : `${facetTitle(names, drop)}: ${(filters[drop] ?? []).map((v) => valueLabel(names, drop, v)).join(", ")}`;
                    return (
                      <li key={drop}>
                        <button type="button" className="btn btn-small" onClick={() => update((next) => next.delete(drop))}>
                          Without {what}
                        </button>{" "}
                        <span className="muted small">{plural(n, "result")}</span>
                      </li>
                    );
                  })}
                </ul>
              </>
            )}
            {!activeCount && q && <p className="muted small">Check the spelling, try fewer or shorter words, or <Link to="/search">browse everything</Link>.</p>}
          </div>
        ) : view === "table" ? (
          <ResultTable results={combined ? combined.map((r) => r.entity) : results} also={combined ? new Map(combined.map((r) => [r.entity.id, r.also])) : undefined} instances={names.instances} matches={matches} />
        ) : (
          <ul className="entity-list">
            {rows.slice(0, limit).map((r) => <EntityRow key={r.entity.id} entity={r.entity} alsoIn={r.also} match={matches.get(r.entity.id)} />)}
          </ul>
        )}
        {view === "list" && rows.length > limit && (
          <div className="results-more">
            <span className="muted small">Showing {limit.toLocaleString()} of {rows.length.toLocaleString()}</span>
            <button type="button" className="btn" onClick={() => setLimit(limit + PAGE)}>
              Show {Math.min(PAGE, rows.length - limit)} more
            </button>
            {/* Every row at once only while that stays quick to draw; larger steps beyond. */}
            {rows.length - limit > PAGE && (rows.length <= SHOW_ALL_MAX
              ? <button type="button" className="btn" onClick={() => setLimit(rows.length)}>Show all {rows.length.toLocaleString()}</button>
              : <button type="button" className="btn" onClick={() => setLimit(limit + BIG_STEP)}>Show {Math.min(BIG_STEP, rows.length - limit).toLocaleString()} more</button>)}
          </div>
        )}
      </div>
    </div>
  );
}
