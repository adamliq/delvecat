import { useMemo } from "react";
import type { Catalog } from "../lib/catalog";
import { mbText, valueText } from "../lib/dataSize";
import { SHOWBACK_BY, showback, totalOf, UNASSIGNED, type ShowbackBy, type ShowbackRow } from "../lib/showback";
import { useDataFlow } from "../lib/useDataFlow";
import { costBy, durationText } from "../lib/searchCost";
import { DataTable } from "./DataTable";

const round = (n: number) => Math.round(n * 100) / 100;

/** License, disk and events per domain, owner team or data product, with a CSV. */
export function ShowbackTable({ rows, by, searchTime }: { rows: ShowbackRow[]; by: ShowbackBy; searchTime?: Map<string, { secs: number; estimated: boolean }> }) {
  const timed = !!searchTime && [...searchTime.values()].some((v) => v.secs > 0);
  const secs = (r: ShowbackRow) => searchTime?.get(r.name)?.secs ?? 0;
  const label = SHOWBACK_BY.find((b) => b.id === by)?.label ?? by;
  const total = rows.reduce((n, r) => n + r.licenceMBPerDay, 0);
  return (
    <DataTable
      rows={rows}
      rowKey={(r) => r.name}
      csvName={`delvecat-showback-by-${by}.csv`}
      label={`Data size by ${label.toLowerCase()}`}
      columns={[
        { label, value: (r) => r.name, render: (r) => (r.name === UNASSIGNED ? <span className="muted">{UNASSIGNED}</span> : r.name) },
        { label: "License a day (MB)", value: (r) => round(r.licenceMBPerDay), render: (r) => <>{r.estimated ? "≈ " : ""}{mbText(r.licenceMBPerDay)}</> },
        { label: "Share of license", value: (r) => (total ? round((100 * r.licenceMBPerDay) / total) : 0), render: (r) => (total ? `${Math.round((100 * r.licenceMBPerDay) / total)}%` : "") },
        { label: "Disk (MB)", value: (r) => round(r.diskMB), render: (r) => <>{r.estimated ? "≈ " : ""}{mbText(r.diskMB)}</> },
        { label: "Events a day", value: (r) => Math.round(r.perDay), render: (r) => valueText(r.perDay, "daily").replace(" a day", "") },
        { label: "Events stored", value: (r) => Math.round(r.stored), render: (r) => Math.round(r.stored).toLocaleString() },
        { label: "Indexes", value: (r) => r.indexes },
        // Saved searches' search time charged to the group (the Search cost tab explains it).
        ...(timed ? [{ label: "Search hours a day", value: (r: ShowbackRow) => round(secs(r) / 3600), render: (r: ShowbackRow) => (secs(r) ? <>{searchTime!.get(r.name)!.estimated ? "≈ " : ""}{durationText(secs(r))}</> : "") }] : []),
      ]}
    />
  );
}

/** One domain's (with its sub-domains) or data product's totals, in a line. */
export function ShowbackTotals({ catalog, by, names }: { catalog: Catalog; by: ShowbackBy; names: Set<string> }) {
  const model = useDataFlow(catalog);
  const t = useMemo(() => (model ? totalOf(showback(catalog, model.indexes, by), names) : undefined), [catalog, model, by, names]);
  const searchSecs = useMemo(() => costBy(catalog, by, { appFallback: false }).filter((r) => names.has(r.name)), [catalog, by, names]);
  const search = searchSecs.reduce((n, r) => n + r.saved, 0);
  if (!model) return <p className="muted small" role="status">Working out its data size…</p>;
  // A group whose searches cost time but which owns no measured index still shows that.
  const sized = !!t && !!(t.licenceMBPerDay || t.diskMB || t.perDay);
  if (!sized && !(search > 0)) return null;
  const est = t?.estimated ? "≈ " : "";
  return (
    <section className="showback-totals" aria-label="Data size">
      <h2>Data size</h2>
      <dl className="facts">
        {sized && t && <>
          <dt>License a day</dt><dd>{est}{mbText(t.licenceMBPerDay)}</dd>
          <dt>Disk</dt><dd>{est}{mbText(t.diskMB)}</dd>
          <dt>Events a day</dt><dd>{valueText(t.perDay, "daily").replace(" a day", "")}</dd>
          <dt>Indexes</dt><dd>{t.indexes.toLocaleString()}</dd>
        </>}
        {search > 0 && <><dt>Search time a day</dt><dd>{searchSecs.some((r) => r.estimated) ? "≈ " : ""}{durationText(search)} <span className="muted small">(saved searches; Data size, Search cost)</span></dd></>}
      </dl>
      {sized && t && <p className="muted small">
        Its indexes&apos; figures, and the part of other indexes its sourcetypes hold (by their share of events{t.estimated ? ": ≈ marks an estimate" : ""}).
        An index shared with another {by === "product" ? "data product" : "group"} is split evenly. Data size, grouped by {by === "product" ? "data product" : "domain"}, compares them all.
      </p>}
    </section>
  );
}
