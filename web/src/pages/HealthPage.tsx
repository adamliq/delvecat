import { StackTag } from "../components/StackTag";
import { FILTER } from "../lib/filterLabels";
import { NoMatches, NotFiltered } from "../components/NoMatches";
import { byLabel } from "../lib/alpha";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { flag, useUrlState } from "../lib/urlState";
import { Link } from "react-router-dom";
import { DataTable } from "../components/DataTable";
import { usePrinting } from "../lib/printing";
import { AckControl, CheckBars, HealthTrend, NewBadge, RemedyBox, webUrlOf } from "../components/HealthParts";
import { Sparkline } from "../components/Sparkline";
import type { Entity, EntityType } from "../generated/catalog";
import { ackStore, type Ack, type AckState } from "../lib/acks";
import { useCatalog } from "../lib/CatalogContext";
import { checkTitle } from "../lib/findings";
import { dailySeries, downloadCsvRows, downloadText, isBuiltin, isUnused, measuredAt, toCsv } from "../lib/health";
import {
  SECTIONS, ago, presentSections, alertSeries, builtinApps, checkCounts, CLEANUP_TYPES, DEPENDENT_EDGES, filterItems, focusFilters, groupRows, hasPrevious, previousBuildAt,
  findingsByName, NONE, withAcks, objectRows, ownerOf, problemSeries, reclaimableMB, resolvedOn, sizeText, thresholdText, withThisBuild, type Filters, type Item,
} from "../lib/healthView";
import { pluralTypeLabel, typeLabel } from "../lib/labels";
import { riskMap } from "../lib/risk";
import { entityPath } from "../lib/routes";
import { IN_SPLUNK, splunkHomeUrl } from "../lib/splunkSource";
import { wholeCatalog } from "../lib/stacks";
import { StatTile, StatTiles } from "../components/StatTile";
import { FilterBar } from "../components/FilterBar";
import { jumpTo, scrollBehavior } from "../lib/motion";
import { StatusLabel } from "../components/StatusLabel";
import { SectionNav } from "../components/SectionNav";
import { inOrder } from "../lib/order";
import { Titled } from "../components/Titled";
import "./HealthPage.css";

// Other pages still import it from here.
export { StatusLabel };

/** "as of 2026-11-06T05:43:46Z" → "Measured as of 06/11/2026, 05:43." in the reader's locale. */
function asOf(message?: string): string {
  const iso = message?.replace(/^as of /, "");
  const d = iso ? new Date(iso) : null;
  return d && !Number.isNaN(d.getTime()) ? `Measured as of ${d.toLocaleString()}.` : "";
}

function ObjectCell({ e }: { e: Entity }) {
  return (
    <><span className="muted rel-type">{typeLabel(e.type)}</span> <Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link><StackTag instance={e.instance} />
      {e.app && <div className="muted small">{e.app}</div>}</>
  );
}

/** The daily series that fits a section: events for data, problem runs or fires for searches. */
function Trend({ e, section }: { e: Entity; section: string }) {
  if (section === "data") {
    const s = dailySeries(e);
    return s ? <Sparkline series={s} label={`Daily events for ${e.name}`} /> : <>—</>;
  }
  if (section === "searches") {
    const p = problemSeries(e);
    const a = alertSeries(e);
    if (!p && !a) return <>—</>;
    return (
      <div className="stack-tight">
        {p && <div><Sparkline series={p} unit="skipped or failed runs" label={`Skipped or failed runs per day for ${e.name}`} /> <span className="muted small">skipped/failed</span></div>}
        {a && <div><Sparkline series={a} unit="alerts fired" label={`Alerts fired per day for ${e.name}`} /> <span className="muted small">fired</span></div>}
      </div>
    );
  }
  return <>—</>;
}

const HEALTH_CSV = ["type", "name", "app", "owner", "check", "status", "message", "first seen", "new", "acknowledged", "id"];
const csvRow = (x: Item) => [
  x.entity.type, x.entity.name, x.entity.app, ownerOf(x.entity), checkTitle(x.check), x.status, x.message, x.since,
  x.isNew ? "yes" : "", x.ack ? `${x.ack.state}${x.ack.until ? ` until ${x.ack.until}` : ""}` : "", x.entity.id,
];

function AtRisk() {
  const { catalog } = useCatalog();
  const [urlParams] = useUrlState();
  const stack = urlParams.get("instance") ?? "";
  // Tens of thousands of objects can be at risk: worked out once, not on every change on the page.
  const rows = useMemo(() => [...riskMap(catalog)].map(([id, risk]) => ({ entity: catalog.byId.get(id)!, risk }))
    .filter((r) => r.entity && (!stack || r.entity.instance === stack))
    .sort((a, b) => (a.risk.severity === b.risk.severity ? 0 : a.risk.severity === "critical" ? -1 : 1)
      || inOrder(a.entity.type, b.entity.type) || inOrder(a.entity.name, b.entity.name)), [catalog, stack]);
  const exportCsv = () => downloadCsvRows("delvecat-at-risk.csv",
    ["type", "name", "app", "risk", "caused by", "problem", "hops", "via", "partly affected", "id"],
    rows.flatMap(({ entity: e, risk }) => risk.causes.map((c) => ({ e, risk, c }))),
    ({ e, risk, c }) => [
      e.type, e.name, e.app, risk.severity, c.root.id, c.problems.map((p) => p.summary).join("; "), c.depth, c.via?.id,
      c.partial ? "yes" : "no", e.id,
    ]);
  return (
    <section id="at-risk">
      <div className="results-bar">
        <h2>At risk from upstream problems <span className="muted">({rows.length})</span></h2>
        <button type="button" className="btn btn-small" onClick={exportCsv} disabled={!rows.length}>Download CSV</button>
      </div>
      <p className="muted small">
        Objects that depend, directly or through other objects, on something with a health finding, a broken reference or
        a disabled object. When something has several sources, one bad source only partly affects it.
      </p>
      <DataTable
        rows={rows}
        rowKey={(r) => r.entity.id}
        empty={<p className="muted">Nothing depends on an object with a problem.</p>}
        limit={50}
        columns={[
          { label: "Object", value: ({ entity: e }) => e.displayName ?? e.name, render: ({ entity: e }) => <ObjectCell e={e} /> },
          { label: "Risk", value: ({ risk }) => (risk.severity === "critical" ? 0 : 1), render: ({ risk }) => <StatusLabel status={risk.severity} /> },
          { label: "Caused by", value: ({ risk }) => risk.causes.map((c) => c.root.displayName ?? c.root.name).join("; "), render: ({ risk }) => risk.causes.map((c) => (
            <div key={c.root.id}>
              <Link to={entityPath(c.root.id)}>{c.root.displayName ?? c.root.name}</Link><StackTag instance={c.root.instance} />: {c.problems.map((p) => p.summary).join("; ")}
              <span className="muted small"> · {c.depth === 1 ? "direct" : `${c.depth} hops`}{c.partial ? " · partly" : ""}</span>
            </div>
          )) },
        ]}
      />
    </section>
  );
}

function Cleanup() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const builtin = flag(params, "builtin");
  const disabled = flag(params, "disabled");
  const type = params.get("ctype") ?? "";
  const safeOnly = flag(params, "safe");
  const setBuiltin = (v: boolean) => update({ builtin: v });
  const setDisabled = (v: boolean) => update({ disabled: v });
  const setType = (v: string) => update({ ctype: v });
  const setSafeOnly = (v: boolean) => update({ safe: v });
  const vendorApps = useMemo(() => builtinApps(catalog.entities), [catalog]);
  const asOf = (e: Entity) => new Date(measuredAt(catalog.bundle, e.instance));
  const dependents = useCallback(
    (e: Entity) => {
      let n = 0;
      for (const t of DEPENDENT_EDGES) catalog.eachEdgeOfType(e.id, false, t, (x) => { if (x.from !== e.id) n++; });
      return n;
    },
    [catalog],
  );
  const candidates = useMemo(() => {
    const unused = catalog.entities.filter(isUnused).map((e) => ({ e, why: e.usage?.reason ?? "", builtin: isBuiltin(e) }));
    const off = disabled
      ? catalog.entities
        .filter((e) => e.disabled && CLEANUP_TYPES.has(e.type) && !isUnused(e))
        .map((e) => ({ e, why: "Disabled", builtin: !!e.app && vendorApps.has(e.app) }))
      : [];
    return [...unused, ...off].map((r) => ({ ...r, deps: dependents(r.e), mb: reclaimableMB(r.e) }));
  }, [catalog, disabled, vendorApps, dependents]);
  const stack = params.get("instance") ?? "";
  const shown = candidates.filter((r) => (builtin || !r.builtin) && (!stack || r.e.instance === stack));
  const rows = shown
    .filter((r) => (!type || r.e.type === type) && (!safeOnly || r.deps === 0))
    .sort((a, b) => inOrder(a.e.type, b.e.type) || inOrder(a.e.name, b.e.name));
  const types = [...new Set(shown.map((r) => r.e.type))].sort();
  const freed = rows.reduce((n, r) => n + (r.mb ?? 0), 0);
  const exportCsv = () => downloadText("delvecat-unused-objects.csv", toCsv([
    ["type", "name", "app", "owner", "reason", "last used", "last changed", "size MB", "dependents", "built-in", "id"],
    ...rows.map(({ e, why, deps, mb, builtin: b }) => [e.type, e.name, e.app, e.owner, why, e.usage?.lastUsed, e.updatedAt, mb, deps, b ? "yes" : "no", e.id]),
  ]));
  return (
    <section id="cleanup">
      <div className="results-bar">
        <h2>Cleanup: unused objects <span className="muted">({rows.length})</span></h2>
        <div className="lineage-controls">
          <label className="sort">
            Type
            <select value={type} onChange={(e) => setType(e.target.value)}>
              <option value="">All types</option>
              {byLabel(types, (t) => pluralTypeLabel(t as EntityType)).map((t) => <option key={t} value={t}>{pluralTypeLabel(t as EntityType)}</option>)}
            </select>
          </label>
          <label className="sort"><input type="checkbox" checked={safeOnly} onChange={(e) => setSafeOnly(e.target.checked)} /> Only ones nothing refers to</label>
          <label className="sort"><input type="checkbox" checked={disabled} onChange={(e) => setDisabled(e.target.checked)} /> Include disabled objects</label>
          <label className="sort"><input type="checkbox" checked={builtin} onChange={(e) => setBuiltin(e.target.checked)} /> Include Splunk built-in apps</label>
          <button type="button" className="btn btn-small" onClick={exportCsv} disabled={!rows.length}>Download CSV</button>
        </div>
      </div>
      <p className="muted small">
        Judged from the usage window of audit, scheduler and web logs, plus lineage: an object is unused when nothing in the
        catalog depends on it and no one ran, viewed or referenced it. Review before deleting anything.
        {freed > 0 && <> Removing the unused indexes listed would free about <strong>{sizeText(freed)}</strong>.</>}
      </p>
      <DataTable
        rows={rows}
        rowKey={(r) => r.e.id}
        limit={50}
        empty={<p className="muted">Nothing unused{builtin ? "" : " in custom apps"}.</p>}
        columns={[
          { label: "Object", value: ({ e }) => e.displayName ?? e.name, render: ({ e }) => (
            <><span className="muted rel-type">{typeLabel(e.type)}</span> <Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link><StackTag instance={e.instance} />{e.disabled && <span className="muted small"> (disabled)</span>}</>
          ) },
          { label: "App", value: ({ e }) => e.app ?? "", render: ({ e, builtin: b }) => <>{e.app ?? "—"}{b && <span className="muted small"> (built-in)</span>}</> },
          { label: "Splunk owner", value: ({ e }) => ownerOf(e), render: ({ e }) => ownerOf(e) || <span className="muted">—</span> },
          { label: "Last used", value: ({ e }) => e.usage?.lastUsed ?? "", render: ({ e }) => (e.usage?.lastUsed ? <Titled title={new Date(e.usage.lastUsed).toLocaleString()}>{ago(e.usage.lastUsed, asOf(e))}</Titled> : <span className="muted">not in the window</span>) },
          { label: "Last changed", value: ({ e }) => e.updatedAt ?? "", render: ({ e }) => (e.updatedAt ? <Titled title={new Date(e.updatedAt).toLocaleString()}>{ago(e.updatedAt, asOf(e))}</Titled> : <span className="muted">—</span>) },
          { label: "Size", value: ({ mb }) => mb ?? -1, render: ({ mb }) => (mb ? sizeText(mb) : <span className="muted">—</span>) },
          { label: "Refers to it", value: ({ deps }) => deps, render: ({ deps }) => (deps === 0 ? <span className="safe-hint" title="No object in the catalog uses, reads or feeds it">nothing (safe to remove)</span> : <>{deps} object{deps === 1 ? "" : "s"}</>) },
          { label: "Why", value: ({ why }) => why },
        ]}
      />
    </section>
  );
}

type View = "objects" | "owners" | "apps";

// Objects printed per area: each comes with every finding and how to fix it, so a full print
// of a large environment would be tens of thousands of pages.
const PRINT_PER_AREA = 200;

export function HealthPage() {
  const { catalog } = useCatalog();
  const bundle = catalog.bundle;
  // The whole catalog when the app is limited to one stack: builds keep some things for it only.
  const whole = wholeCatalog(bundle);
  const store = useMemo(() => ackStore(), []);
  const [acks, setAcks] = useState<Ack[]>([]);
  const [canWrite, setCanWrite] = useState(false);
  const [params, update] = useUrlState();
  const filters: Filters = useMemo(() => ({
    status: (params.get("status") ?? "") as Filters["status"],
    section: params.get("area") ?? undefined,
    check: params.get("check") ?? undefined,
    owner: params.get("owner") ?? undefined,
    app: params.get("app") ?? undefined,
    instance: params.get("instance") ?? undefined,
    text: params.get("q") ?? undefined,
    object: params.get("object") ?? undefined,
    onlyNew: flag(params, "new"),
    showHandled: flag(params, "acked"),
  }), [params]);
  // Findings acknowledged during this visit stay in view (with Undo) until the filters change.
  const [kept, setKept] = useState<Set<string>>(() => new Set());
  useEffect(() => setKept(new Set()), [params]);
  const view: View = (["owners", "apps"] as View[]).includes(params.get("view") as View) ? (params.get("view") as View) : "objects";
  const KEYS: Record<keyof Filters, string> = { status: "status", section: "area", check: "check", owner: "owner", app: "app", instance: "instance", text: "q", object: "object", onlyNew: "new", showHandled: "acked" };
  const toParams = (f: Partial<Filters>) => Object.fromEntries(Object.entries(f).map(([k, v]) => [KEYS[k as keyof Filters], v]));
  // Replaces the findings filters only (the cleanup report keeps its own).
  const setFilters = (f: Filters, v: View = view) =>
    update({ ...Object.fromEntries(Object.values(KEYS).map((k) => [k, undefined])), ...toParams(f), view: v === "objects" ? undefined : v });
  const setView = (v: View) => update({ view: v === "objects" ? undefined : v });
  const printing = usePrinting();
  const listTop = useRef<HTMLDivElement>(null);
  const countRef = useRef<HTMLSpanElement>(null);
  const prefix = useMemo(() => splunkHomeUrl().replace(/\/app\/launcher\/home$/, ""), []);

  useEffect(() => {
    let live = true;
    store.list().then((a) => live && setAcks(a)).catch(() => undefined);
    store.canWrite().then((w) => live && setCanWrite(w)).catch(() => undefined);
    return () => { live = false; };
  }, [store]);

  // Arriving with a finding chosen (from Findings or an object's page): start at the list.
  const arrivedFiltered = useRef(!!(params.get("check") || params.get("q") || params.get("object")));
  useEffect(() => {
    if (!arrivedFiltered.current) return;
    arrivedFiltered.current = false;
    requestAnimationFrame(() => listTop.current?.scrollIntoView({ block: "start" }));
  }, []);

  const ackMap = useMemo(() => new Map(acks.map((a) => [`${a.entity}\u0000${a.check}`, a])), [acks]);
  // With a stack chosen, everything on the page (tiles included) is about that stack.
  const stack = params.get("instance") ?? "";
  // Each stack of a merged catalog has its own health report (when it measured health).
  const here = stack || (whole !== bundle ? bundle.instances[0]?.id : undefined);
  const healthReports = whole.ingestionReport?.filter((r) => r.connector === "health") ?? [];
  const report = healthReports.find((r) => !!here && r.instance === here) ?? healthReports[0];
  // Findings are read from the catalog once; acknowledging one then only re-marks findings.
  // Sorted by name here, once, so each area's list only has to put critical objects first.
  // (The whole catalog's are kept, shared with Findings; one stack's are picked from them.)
  const raw = useMemo(() => {
    const every = findingsByName(catalog);
    return stack ? every.filter((x) => x.entity.instance === stack) : every;
  }, [catalog, stack]);
  const all = useMemo(() => withAcks(raw, ackMap), [raw, ackMap]);
  const areaOptions = useMemo(() => presentSections(all, (i) => i.section), [all]);
  const open = useMemo(() => all.filter((x) => !x.handled), [all]);
  // One pass for the check bar (every check) and, when no check is chosen, the list too.
  const anyCheck = useMemo(() => filterItems(all, { ...filters, check: undefined }), [all, filters]);
  const list = useMemo(() => (filters.check || kept.size ? filterItems(all, filters, kept) : anyCheck), [all, filters, kept, anyCheck]);
  const counts = useMemo(() => checkCounts(anyCheck), [anyCheck]);
  const listObjects = useMemo(() => new Set(list.map((x) => x.entity.id)).size, [list]);
  const compare = hasPrevious(bundle);
  const prevAt = previousBuildAt(bundle);
  const resolved = useMemo(() => resolvedOn(catalog, stack), [catalog, stack]);
  // Builds count the trend for every stack together: with one chosen, it is not that stack's.
  const trendOfAll = whole !== bundle || (!!stack && bundle.instances.length > 1);
  // This build's point counted as the tiles are (with the checks added as the catalog loads),
  // when the findings here are the whole catalog's.
  const trend = useMemo(() => (trendOfAll ? whole.healthHistory ?? [] : withThisBuild(whole.healthHistory ?? [], whole.generatedAt, all)), [whole, trendOfAll, all]);
  const unusedCustom = useMemo(() => catalog.entities.filter((e) => isUnused(e) && !isBuiltin(e) && (!stack || e.instance === stack)).length, [catalog, stack]);
  const atRisk = useMemo(() => {
    const risk = riskMap(catalog);
    if (!stack) return risk.size;
    let n = 0;
    for (const id of risk.keys()) if (catalog.byId.get(id)?.instance === stack) n++;
    return n;
  }, [catalog, stack]);

  const active = Object.entries(filters).some(([k, v]) => k !== "showHandled" && !!v);
  const clearFilters = () => setFilters({ showHandled: filters.showHandled });
  const sections = useMemo(() => {
    const bySection = new Map<string, Item[]>();
    for (const x of list) (bySection.get(x.section) ?? bySection.set(x.section, []).get(x.section)!).push(x);
    const present = new Set(all.map((x) => x.section));
    return SECTIONS.map((s) => ({ ...s, rows: objectRows(bySection.get(s.id) ?? [], true) }))
      .filter((s) => s.rows.length || (!active && s.checks.length && present.has(s.id)) || (!active && ["data", "searches", "forwarders"].includes(s.id)));
  }, [list, all, active]);
  const objectTiles = useMemo(() => {
    const critical = new Set<string>();
    const warning = new Set<string>();
    for (const x of open) (x.status === "critical" ? critical : warning).add(x.entity.id);
    for (const id of critical) warning.delete(id);
    // The findings too: Findings counts those, so each tile says both.
    const findings = { critical: open.filter((x) => x.status === "critical").length, warning: open.filter((x) => x.status !== "critical").length };
    return { critical: critical.size, warning: warning.size, isNew: open.filter((x) => x.isNew).length, findings };
  }, [open]);

  const owners = useMemo(() => [...new Set(all.map((x) => ownerOf(x.entity)).filter(Boolean))].sort(), [all]);
  const apps = useMemo(() => [...new Set(all.map((x) => x.entity.app ?? "").filter(Boolean))].sort(), [all]);

  if (!report) {
    return (
      <div className="stack">
        <h1>Health report</h1>
        <p className="muted">This bundle has no usage or health data. Build it without <code>--no-usage</code> to include it.</p>
      </div>
    );
  }

  const set = (patch: Partial<Filters>) => update(toParams(patch));
  // After a control above the list filters it: go to the list, and put focus on how many
  // findings match, so keyboard and screen reader users carry on from there.
  const showList = () => requestAnimationFrame(() => {
    listTop.current?.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
    countRef.current?.focus({ preventScroll: true });
  });
  const focus = (patch: Partial<Filters>, v: View = "objects") => {
    setFilters(focusFilters(filters, patch), v); // on the stack chosen, as the tiles count
    showList();
  };
  const jump = (id: string) => jumpTo(document.getElementById(id));

  const save = async (x: Item, state: AckState, days: number | undefined, note: string) => {
    const until = days ? new Date(Date.now() + days * 86400000).toISOString() : undefined;
    const ack = await store.save({ entity: x.entity.id, check: x.check, state, until, status: x.status, note: note || undefined });
    setKept((k) => new Set(k).add(`${x.entity.id}\u0000${x.check}`));
    setAcks((a) => [...a.filter((y) => y._key !== ack._key), ack]);
  };
  const remove = async (ack: Ack) => {
    await store.remove(ack._key);
    setAcks((a) => a.filter((y) => y._key !== ack._key));
  };

  const nFindings = (n: number, what: string) => `${n.toLocaleString()} ${what}${n === 1 ? "" : "s"}`;
  const tiles: { num: number; label: string; one?: string; note?: string; tone?: "critical" | "warning"; onClick: () => void; title: string }[] = [
    { num: objectTiles.critical, label: "objects critical", one: "object critical", note: nFindings(objectTiles.findings.critical, "critical finding"), tone: "critical", onClick: () => focus({ status: "critical" }), title: "Show critical findings" },
    { num: objectTiles.warning, label: "objects with warnings", one: "object with warnings", note: `only warnings; ${nFindings(objectTiles.findings.warning, "warning")} in all`, tone: "warning", onClick: () => focus({ status: "warning" }), title: "Show warnings" },
    ...(compare ? [
      { num: objectTiles.isNew, label: "new since the last build", onClick: () => focus({ onlyNew: true }), title: `Show findings that are new${prevAt ? ` since the build of ${new Date(prevAt).toLocaleString()}` : ""}` },
      { num: resolved.length, label: "fixed since the last build", onClick: () => jump("resolved"), title: "Show what was fixed" },
    ] : []),
    { num: all.length - open.length, label: "acknowledged", onClick: () => focus({ showHandled: true }), title: "Show acknowledged findings too" },
    { num: atRisk, label: "at risk upstream", onClick: () => jump("at-risk"), title: "Objects that depend on something with a problem" },
    { num: unusedCustom, label: "unused objects (custom apps)", one: "unused object (custom apps)", onClick: () => jump("cleanup"), title: "Cleanup report" },
  ];

  const webUrl = (e: Entity) => webUrlOf(bundle, e);

  return (
    <div className="stack" data-sections="">
      <div>
        <div className="title-row">
          <h1>Health report</h1>
          <button type="button" className="btn btn-small" onClick={() => window.print()} title="Print or save as PDF: every finding on this page, with how to fix it">Print report</button>
        </div>
        <p className="lede">Data freshness, volume, ingestion and scheduler problems, tokens, storage, and objects nobody uses.</p>
        {(() => {
          // Measured well before the build that published it: say so where the figures are read.
          const t = Date.parse(report.message?.replace(/^as of /, "") ?? ""), built = Date.parse(catalog.bundle.generatedAt);
          const days = Number.isNaN(t) ? 0 : Math.floor((built - t) / 86400000);
          return days >= 2
            ? <p className="small callout-warning" role="note"><StatusLabel status="warning" /> {asOf(report.message)} That is {days} days before this build, so these findings may be out of date.</p>
            : <p className="muted small">{asOf(report.message)}</p>;
        })()}
        {printing && sections.some((s) => s.rows.length > PRINT_PER_AREA) && (
          <p className="small">This printed report shows the first {PRINT_PER_AREA} objects of each area, worst first. Download the CSV from the Health page for every finding.</p>
        )}
        <details className="health-thresholds">
          <summary className="small">Thresholds</summary>
          <p className="muted small">{thresholdText(report.thresholds)}. <Link to="/test-library">Test library: every check, numbered, with its thresholds and when it is critical</Link>.</p>
        </details>
      </div>

      <div className="health-top">
      <div className="health-top-main">
      <StatTiles label="Health at a glance">
        {tiles.map((t) => (
          <StatTile key={t.label} value={t.num.toLocaleString()} label={t.num === 1 ? t.one ?? t.label : t.label}
            note={t.note} severity={t.tone && t.num > 0 ? t.tone : undefined} onClick={t.onClick} title={t.title} />
        ))}
      </StatTiles>

      {trend.length > 1 ? (
        <>
          {trendOfAll && (
            <p className="muted small">
              All stacks: builds keep this trend for the whole catalog, so it counts every stack, not only{" "}
              {whole.instances.find((i) => i.id === here)?.name ?? here}.
            </p>
          )}
          <HealthTrend history={trend} />
        </>
      ) : (
        <p className="muted small">The trend and what changed appear after the next build: each build is compared with the one before it.</p>
      )}

      </div>
      {counts.length > 0 && (
        <section className="health-top-checks">
          <h2>Findings by check</h2>
          <CheckBars counts={counts} selected={filters.check} onSelect={(check) => { set({ check }); showList(); }} />
        </section>
      )}
      </div>

      <div ref={listTop} className="health-filters">
        <FilterBar
          label="Filter findings"
          chips={[
            ...(filters.check ? [{ key: "check", label: "Check", value: checkTitle(filters.check), onRemove: () => set({ check: undefined }) }] : []),
            ...(filters.object ? [{ key: "object", label: "Object", value: (() => { const e = catalog.byId.get(filters.object); return e ? e.displayName ?? e.name : filters.object; })(), onRemove: () => set({ object: undefined }) }] : []),
          ]}
          onClearAll={active ? clearFilters : undefined}
          fields={[
            { kind: "search", key: "q", label: "Contains", value: filters.text ?? "", placeholder: "text, object or owner", onChange: (v) => set({ text: v }) },
            { kind: "select", ordered: true, key: "status", label: FILTER.status.label, value: filters.status ?? "", options: [["critical", "Critical"], ["warning", "Warning"]], allLabel: FILTER.status.all, onChange: (v) => set({ status: v as Filters["status"] }) },
            { kind: "select", key: "area", label: FILTER.area.label, value: filters.section ?? "", allLabel: FILTER.area.all,
              options: areaOptions, onChange: (v) => set({ section: v }) },
            ...(bundle.instances.length > 1
              ? [{ kind: "select" as const, key: "instance", label: FILTER.stack.label, value: filters.instance ?? "", allLabel: FILTER.stack.all,
                  options: bundle.instances.map((i): [string, string] => [i.id, i.name ?? i.id]), onChange: (v: string) => set({ instance: v }) }]
              : []),
            { kind: "select", key: "owner", label: FILTER.owner.label, value: filters.owner ?? "", allLabel: FILTER.owner.all,
              options: [...owners.map((o): [string, string] => [o, o]), ...(all.some((x) => !ownerOf(x.entity)) ? [[NONE, "No owner"] as [string, string]] : [])], onChange: (v) => set({ owner: v }) },
            { kind: "select", key: "app", label: FILTER.app.label, value: filters.app ?? "", allLabel: FILTER.app.all,
              options: [...apps.map((x): [string, string] => [x, x]), ...(all.some((x) => !x.entity.app) ? [[NONE, "No app"] as [string, string]] : [])], onChange: (v) => set({ app: v }) },
          ]}
          extra={<>
            {compare && <label className="sort fb-check"><input type="checkbox" checked={!!filters.onlyNew} onChange={(e) => set({ onlyNew: e.target.checked })} /> New only</label>}
            <label className="sort fb-check"><input type="checkbox" checked={!!filters.showHandled} onChange={(e) => set({ showHandled: e.target.checked })} /> Show acknowledged</label>
          </>}
        />
      </div>

      <div className="results-bar">
        <div className="seg" role="group" aria-label="Group findings">
          {([["objects", "By object"], ["owners", "By owner"], ["apps", "By app"]] as [View, string][]).map(([v, label]) => (
            <button key={v} type="button" aria-pressed={view === v} className={view === v ? "active" : undefined} onClick={() => setView(v)}>{label}</button>
          ))}
        </div>
        <span className="muted small results-count" role="status" tabIndex={-1} ref={countRef}>{list.length.toLocaleString()} finding{list.length === 1 ? "" : "s"}{active ? " match" : ""} on {listObjects.toLocaleString()} object{listObjects === 1 ? "" : "s"}</span>
        <Link className="btn btn-small" to={`/findings${(() => {
          const q = new URLSearchParams();
          const add = (k: string, v?: string) => { if (v) q.set(k, v); };
          add("status", filters.status); add("section", filters.section); add("check", filters.check); add("instance", filters.instance);
          // Health's owner is the Splunk owner: Findings' "owner" is the team, else the Splunk owner.
          // "No owner" and "No app" are passed on too (Findings reads NONE's "(none)" the same way).
          add("app", filters.app); add("splunkOwner", filters.owner); add("q", filters.text);
          if (filters.onlyNew) q.set("new", "1");
          if (filters.showHandled) q.set("acked", "1");
          const t = q.toString(); return t ? `?${t}` : "";
        })()}`} title="The same findings as one sortable list, with these filters">Open in Findings</Link>
        <button type="button" className="btn btn-small" disabled={!list.length}
          onClick={() => downloadCsvRows("delvecat-health-findings.csv", HEALTH_CSV, list, csvRow)}>Download CSV</button>
      </div>
      <p className="muted small">
        {canWrite
          ? <>Acknowledge a finding to accept it or snooze it; acknowledged findings are hidden until they get worse or the snooze ends. Kept {store.where}.</>
          : IN_SPLUNK ? <>Catalog publishers and admins can accept or snooze findings; everyone sees what they decided.</> : null}
      </p>

      <SectionNav deps={`${view}|${sections.map((s) => s.id).join(",")}`} />
      {/* With filters, sections without a match are left out: with none left, say so. */}
      {view === "objects" && active && !sections.length && <NoMatches noun="finding" onClear={clearFilters} />}
      {view === "objects" && sections.map((s) => (
        <section key={s.id} id={`health-${s.id}`}>
          <h2>{s.title} <span className="muted">({s.rows.length})</span></h2>
          <DataTable
            className="mini-table health-findings"
            rows={s.rows}
            rowKey={(r) => r.entity.id}
            limit={25}
            printMax={PRINT_PER_AREA}
            empty={active ? <NoMatches noun="finding" onClear={clearFilters} /> : <p className="muted">{s.empty}</p>}
            columns={[
              { label: "Object", value: (r) => r.entity.displayName ?? r.entity.name, render: (r) => <ObjectCell e={r.entity} /> },
              { label: "Status", value: (r) => (r.status === "critical" ? 0 : 1), render: (r) => <StatusLabel status={r.status} /> },
              { label: "Findings", value: (r) => r.items.map((x) => x.message).join("; "), render: (r) => [...r.items].sort((a, b) => (a.status === "critical" ? 0 : 1) - (b.status === "critical" ? 0 : 1)).map((x) => (
                <div key={x.check} className={`finding${x.handled ? " finding-handled" : ""}`}>
                  <div>
                    {/* Which finding made the object critical: each says its own severity. */}
                    {r.items.length > 1 && <><StatusLabel status={x.status} />{" "}</>}
                    <strong className="small">{checkTitle(x.check)}</strong>{x.isNew && <> <NewBadge /></>}
                    {x.since && !x.isNew && compare && <Titled className="muted small" title={new Date(x.since).toLocaleString()}> · first seen {ago(x.since)}</Titled>}
                  </div>
                  <div>{x.message}</div>
                  <div className="finding-actions">
                    <RemedyBox item={x} webUrl={webUrl(x.entity)} inSplunk={IN_SPLUNK} prefix={prefix} />
                    <AckControl compact item={x} canWrite={canWrite} onSave={(st, d, n) => save(x, st, d, n)} onRemove={remove} />
                  </div>
                </div>
              )) },
              { label: "Splunk owner", value: (r) => ownerOf(r.entity), render: (r) => ownerOf(r.entity) || <span className="muted">—</span> },
              ...(s.id === "data" || s.id === "searches"
                ? [{ label: s.id === "data" ? "Daily events" : "Per day", noSort: true, value: () => "", render: (r: { entity: Entity }) => <Trend e={r.entity} section={s.id} /> }]
                : []),
            ]}
          />
        </section>
      ))}

      {view !== "objects" && (
        <section>
          <h2>{view === "owners" ? "Who needs to act" : "Findings by app"}</h2>
          <p className="muted small">Click a row's name to see its findings. The CSV above has every finding with its {view === "owners" ? "owner" : "app"}, to send to each team.</p>
          <DataTable
            rows={groupRows(list, view === "owners" ? "owner" : "app")}
            rowKey={(r) => r.key || "(none)"}
            empty={active ? <NoMatches noun="finding" onClear={clearFilters} /> : <p className="muted">No findings.</p>}
            csvName={view === "owners" ? "delvecat-health-by-owner.csv" : "delvecat-health-by-app.csv"}
            columns={[
              { label: view === "owners" ? "Splunk owner" : "App", value: (r) => r.key, render: (r) => (
                <button type="button" className="link-btn" onClick={() => focus({ ...filters, [view === "owners" ? "owner" : "app"]: r.key || NONE }, "objects")}>
                  {r.key || <span className="muted">(none)</span>}
                </button>
              ) },
              { label: "Critical", value: (r) => r.critical },
              { label: "Warnings", value: (r) => r.warning },
              ...(compare ? [{ label: "New", value: (r: { newFindings: number }) => r.newFindings }] : []),
              { label: "Objects", value: (r) => r.objects },
              { label: "Most common", value: (r) => r.top.join("; ") },
            ]}
          />
        </section>
      )}

      {compare && (
        <section id="resolved">
          <h2>Fixed since the last build <span className="muted">({resolved.length})</span></h2>
          <p className="muted small">Findings the previous build had that this one does not: fixed, or the object was disabled or removed.</p>
          {active && <NotFiltered />}
          <DataTable
            rows={resolved}
            rowKey={(r) => `${r.id}|${r.check}`}
        limit={50}
            empty={<p className="muted">Nothing was fixed since the last build.</p>}
            columns={[
              { label: "Object", value: (r) => r.name, render: (r) => (
                <><span className="muted rel-type">{typeLabel(r.type as EntityType)}</span>{" "}
                  {catalog.byId.has(r.id) ? <Link to={entityPath(r.id)}>{r.name}</Link> : r.name}
                  {r.app && <div className="muted small">{r.app}</div>}</>
              ) },
              { label: "Was", value: (r) => (r.status === "critical" ? 0 : 1), render: (r) => <StatusLabel status={r.status} /> },
              { label: "Finding", value: (r) => `${checkTitle(r.check)}: ${r.message}`, render: (r) => <><strong className="small">{checkTitle(r.check)}</strong><div>{r.message}</div></> },
              { label: "How", value: (r) => r.how ?? "", render: (r) => (r.how === "fixed" ? "Fixed" : r.how === "removed" ? "Object removed" : r.how === "disabled" ? "Object disabled" : "—") },
              { label: "Open for", value: (r) => r.since ?? "", render: (r) => (r.since ? ago(r.since, new Date(bundle.generatedAt)).replace(" ago", "") : "—") },
            ]}
          />
        </section>
      )}

      {/* These two lists do not follow the filter bar: said so while the findings above are filtered. */}
      {active && <NotFiltered>{filters.instance
        ? <>Of the filters above, only Stack limits <em>At risk</em> below; <em>Cleanup</em> is not limited by them.</>
        : <><em>At risk</em> and <em>Cleanup</em> below are not limited by the filters above.</>}</NotFiltered>}
      <AtRisk />
      <Cleanup />
    </div>
  );
}

