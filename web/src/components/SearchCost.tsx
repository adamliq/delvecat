import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import { checkTitle } from "../lib/findings";
import { entityPath } from "../lib/routes";
import { UNASSIGNED } from "../lib/showback";
import { COST_BY, costBy, durationText, searchCosts, workloadPools, type CostBy } from "../lib/searchCost";
import { DataTable } from "./DataTable";

const hours = (secs: number) => Math.round((secs / 3600) * 1000) / 1000;
const TOP = 25;

/** The Search cost tab of Data size: search time a day by group, the costliest scheduled
 * searches with the findings that say how to make them cheaper, and workload pools. */
export function SearchCostView({ catalog, by, setBy }: { catalog: Catalog; by: CostBy; setBy: (b: CostBy) => void }) {
  const costs = useMemo(() => searchCosts(catalog), [catalog]);
  const rows = useMemo(() => costBy(catalog, by), [catalog, by]);
  const top = useMemo(() => costs.filter((c) => c.scheduled).slice(0, TOP), [costs]);
  const pools = useMemo(() => workloadPools(costs), [costs]);
  const label = COST_BY.find((b) => b.id === by)!.label;
  const total = rows.reduce((n, r) => n + r.saved + r.adhoc, 0);
  if (!costs.length && !rows.length) {
    return <p className="muted">No search time is measured in this catalog: it comes from the audit log (_audit), which the build reads unless it is run with --no-usage.</p>;
  }
  return (
    <section aria-label="Search cost">
      <div className="topo-toolbar">
        <label className="sort">
          Charge to
          <select value={by} onChange={(e) => setBy(e.target.value as CostBy)}>
            {COST_BY.map((b) => <option key={b.id} value={b.id}>{b.label}</option>)}
          </select>
        </label>
      </div>
      <p className="small muted">
        Search time a day, from the run time the audit log records for each search, averaged over the window the build read.
        {by === "owner" && " A saved search goes to the owner team its annotation names; with none, to its app (marked “app”)."}
        {(by === "domain" || by === "product") && ` A saved search goes to the ${label.toLowerCase()} its annotation names; with none, it is split evenly among the indexes it reads and goes where theirs do (≈ marks those estimates).`}
        {by === "app" ? " Ad-hoc and dashboard search time is counted by app only, never by user." : " Ad-hoc search time is known by app only: choose App to see it."}
      </p>
      <DataTable
        rows={rows}
        rowKey={(r) => r.name}
        csvName={`delvecat-search-cost-by-${by}.csv`}
        label={`Search time by ${label.toLowerCase()}`}
        columns={[
          { label, value: (r) => r.name, render: (r) => (r.name === UNASSIGNED ? <span className="muted">{UNASSIGNED}</span> : <>{r.name}{r.fromApp && <span className="muted small"> app</span>}</>) },
          { label: "Saved searches (hours a day)", value: (r) => hours(r.saved), render: (r) => <>{r.estimated ? "≈ " : ""}{durationText(r.saved)}</> },
          ...(by === "app" ? [{ label: "Ad-hoc and dashboards (hours a day)", value: (r: (typeof rows)[number]) => hours(r.adhoc), render: (r: (typeof rows)[number]) => (r.adhoc ? durationText(r.adhoc) : "") }] : []),
          { label: "Share", value: (r) => (total ? Math.round((1000 * (r.saved + r.adhoc)) / total) / 10 : 0), render: (r) => (total ? `${Math.round((100 * (r.saved + r.adhoc)) / total)}%` : "") },
          { label: "Saved searches", value: (r) => r.searches },
        ]}
      />
      <h2>The {Math.min(TOP, top.length)} costliest scheduled searches</h2>
      {top.length ? (
        <DataTable
          rows={top}
          rowKey={(c) => c.e.id}
          csvName="delvecat-costliest-searches.csv"
          label="Costliest scheduled searches"
          columns={[
            { label: "Search", value: (c) => c.e.name, render: (c) => <Link to={entityPath(c.e.id)}>{c.e.name}</Link> },
            { label: "App", value: (c) => c.e.app ?? "" },
            { label: "Search time a day (s)", value: (c) => Math.round(c.perDay), render: (c) => durationText(c.perDay) },
            { label: "Runs", value: (c) => c.runs, render: (c) => `${c.runs.toLocaleString()} in ${Math.round(c.days)} days` },
            { label: "Time a run (s)", value: (c) => (c.perRun === undefined ? null : Math.round(c.perRun * 10) / 10), render: (c) => (c.perRun === undefined ? "" : durationText(c.perRun)) },
            { label: "Reads", value: (c) => c.indexes.map((i) => i.name).join(" "), render: (c) => c.indexes.length ? c.indexes.map((i, n) => <span key={i.id}>{n ? ", " : ""}<Link to={entityPath(i.id)}>{i.name}</Link></span>) : <span className="muted">no index named</span> },
            { label: "To make it cheaper", value: (c) => c.findings.map((f) => f.check).join(" "), render: (c) => c.findings.map((f, n) => <span key={f.check}>{n ? ", " : ""}<Link to={`/health?check=${encodeURIComponent(f.check)}&object=${encodeURIComponent(c.e.id)}`}>{checkTitle(f.check)}</Link></span>) },
            ...(pools.length ? [{ label: "Workload pool", value: (c: (typeof top)[number]) => c.workloadPool ?? "" }] : []),
          ]}
        />
      ) : <p className="muted">No scheduled search has measured search time.</p>}
      {pools.length > 0 && (
        <p className="small muted">
          Workload pools set on saved searches: {pools.map((p, i) => <span key={p.pool}>{i ? "; " : ""}<code>{p.pool}</code> ({p.searches.toLocaleString()} {p.searches === 1 ? "search" : "searches"}, {durationText(p.perDay)} a day)</span>)}.
        </p>
      )}
    </section>
  );
}
