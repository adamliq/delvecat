import { useMemo } from "react";
import type { Catalog } from "../lib/catalog";
import { mbText, valueText } from "../lib/dataSize";
import { SHOWBACK_BY, showback, totalOf, UNASSIGNED, type ShowbackBy, type ShowbackRow } from "../lib/showback";
import { useDataFlow } from "../lib/useDataFlow";
import { DataTable } from "./DataTable";

const round = (n: number) => Math.round(n * 100) / 100;

/** License, disk and events per domain, owner team or data product, with a CSV. */
export function ShowbackTable({ rows, by }: { rows: ShowbackRow[]; by: ShowbackBy }) {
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
      ]}
    />
  );
}

/** One domain's (with its sub-domains) or data product's totals, in a line. */
export function ShowbackTotals({ catalog, by, names }: { catalog: Catalog; by: ShowbackBy; names: Set<string> }) {
  const model = useDataFlow(catalog);
  const t = useMemo(() => (model ? totalOf(showback(catalog, model.indexes, by), names) : undefined), [catalog, model, by, names]);
  if (!model) return <p className="muted small" role="status">Working out its data size…</p>;
  if (!t || (!t.licenceMBPerDay && !t.diskMB && !t.perDay)) return null;
  const est = t.estimated ? "≈ " : "";
  return (
    <section className="showback-totals" aria-label="Data size">
      <h2>Data size</h2>
      <dl className="facts">
        <dt>License a day</dt><dd>{est}{mbText(t.licenceMBPerDay)}</dd>
        <dt>Disk</dt><dd>{est}{mbText(t.diskMB)}</dd>
        <dt>Events a day</dt><dd>{valueText(t.perDay, "daily").replace(" a day", "")}</dd>
        <dt>Indexes</dt><dd>{t.indexes.toLocaleString()}</dd>
      </dl>
      <p className="muted small">
        Its indexes&apos; figures, and the part of other indexes its sourcetypes hold (by their share of events{t.estimated ? ": ≈ marks an estimate" : ""}).
        An index shared with another {by === "product" ? "data product" : "group"} is split evenly. Data size, grouped by {by === "product" ? "data product" : "domain"}, compares them all.
      </p>
    </section>
  );
}
