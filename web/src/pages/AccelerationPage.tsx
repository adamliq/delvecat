import { useMemo } from "react";
import { Link } from "react-router-dom";
import { DataTable } from "../components/DataTable";
import { StackTag } from "../components/StackTag";
import { StatTile, StatTiles } from "../components/StatTile";
import { StatusLabel } from "../components/StatusLabel";
import type { Entity } from "../generated/catalog";
import { accelerationRows, accelerationTotals, sortAccelRows, type AccelProblem, type AccelRow } from "../lib/acceleration";
import { useCatalog } from "../lib/CatalogContext";
import { mbText } from "../lib/dataSize";
import { entityPath } from "../lib/routes";
import { useUrlState } from "../lib/urlState";

const PROBLEM: Record<AccelProblem, { text: string; why: string; level: "critical" | "warning" }> = {
  needed: {
    text: "Searches find nothing",
    why: "Not accelerated, yet a search reads it with summariesonly=true: that search reads only the acceleration summary, and there is none, so it returns nothing, every time, without an error.",
    level: "critical",
  },
  unused: {
    text: "Accelerated, read by nothing",
    why: "Accelerated, but no enabled search, detection or dashboard in the catalog reads it: keeping the summary up to date costs CPU on the indexers and disk for nothing.",
    level: "warning",
  },
  leftover: {
    text: "Summary left over",
    why: "No longer accelerated, but its summary is still on disk: it is not kept up to date, and searches with summariesonly=true read its old results without saying so.",
    level: "warning",
  },
};

const SHOW = ["needed", "unused"] as const;
type Show = (typeof SHOW)[number];

/** "-30d" as "30 days"; other times as given. */
function earliestText(t: string | undefined): string | undefined {
  const m = t ? /^-(\d+)(mon|[smhdwy])$/.exec(t.trim()) : null;
  if (!m) return t;
  const unit = { s: "second", m: "minute", h: "hour", d: "day", w: "week", mon: "month", y: "year" }[m[2]]!;
  return `${m[1]} ${unit}${m[1] === "1" ? "" : "s"}`;
}

function names(list: Entity[]): string {
  return list.map((e) => e.displayName ?? e.name).join(", ");
}

function SearchLinks({ list }: { list: Entity[] }) {
  return (
    <>
      {list.map((e, i) => (
        <span key={e.id}>{i > 0 && ", "}<Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link></span>
      ))}
    </>
  );
}

/** Data models: whether each is accelerated, what its summary holds, and who reads it. */
export function AccelerationPage() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const all = useMemo(() => sortAccelRows(accelerationRows(catalog)), [catalog]);
  const totals = useMemo(() => accelerationTotals(all), [all]);
  const showParam = params.get("show") ?? "";
  const show = (SHOW as readonly string[]).includes(showParam) ? (showParam as Show) : undefined;
  const rows = show ? all.filter((r) => r.problem === show) : all;
  const multiStack = catalog.bundle.instances.length > 1;
  const attention = all.filter((r) => r.problem);

  if (!all.length) {
    return (
      <div className="stack">
        <div>
          <h1>Data model acceleration</h1>
          <p className="lede">This catalog has no data models.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="stack">
      <div>
        <h1>Data model acceleration</h1>
        <p className="lede">
          Which data models are accelerated, how big their summaries are, and which detections read them. An accelerated data
          model keeps a summary (a pre-built index of its fields) that <code>tstats</code> searches read quickly. A search
          with <code>summariesonly=true</code> reads only that summary, so on a model that is not accelerated it finds nothing.
        </p>
      </div>

      <StatTiles label="Data model acceleration">
        <StatTile value={totals.accelerated} of={all.length} label="accelerated" note="Data models with a summary kept up to date" />
        <StatTile value={totals.needed} label="not accelerated but needed" note="A search reads it with summariesonly"
          severity={totals.needed ? "critical" : undefined} onClick={() => update({ show: show === "needed" ? undefined : "needed" })} active={show === "needed"} />
        <StatTile value={totals.unused} label="accelerated and unused" note="Nothing in the catalog reads it"
          severity={totals.unused ? "warning" : undefined} onClick={() => update({ show: show === "unused" ? undefined : "unused" })} active={show === "unused"} />
        <StatTile value={mbText(totals.summaryMB)} label="total summary size"
          note={totals.wastedMB ? `${mbText(totals.wastedMB)} of it unused or left over` : "Disk the data model summaries take"} />
      </StatTiles>

      {attention.length > 0 && (
        <section>
          <h2>Needs attention <span className="muted">({attention.length})</span></h2>
          <ul className="accel-attention">
            {attention.map((r) => (
              <li key={r.entity.id}>
                <span className={`status-label status-${r.problem === "needed" ? "critical" : "warning"}`}>{PROBLEM[r.problem!].text}</span>{" "}
                <Link to={entityPath(r.entity.id)}>{r.entity.displayName ?? r.entity.name}</Link><StackTag instance={r.stack} />
                {r.problem === "needed" && <>: read with summariesonly by <SearchLinks list={r.summariesOnly} /></>}
                {r.problem !== "needed" && r.summary?.sizeMB !== undefined && <>: its summary takes {mbText(r.summary.sizeMB)}</>}
                <div className="muted small">{PROBLEM[r.problem!].why}</div>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section>
        <h2>
          {show === "needed" ? "Not accelerated but needed" : show === "unused" ? "Accelerated and unused" : "Data models"}{" "}
          <span className="muted">({rows.length})</span>
          {show && <> <button type="button" className="btn btn-small" onClick={() => update({ show: undefined })}>Show all</button></>}
        </h2>
        <p className="muted small">
          Detections are correlation searches and searches mapped to MITRE ATT&amp;CK; only enabled ones are counted. The
          summary figures are as Splunk reported them when the catalog was built.
        </p>
        <DataTable<AccelRow>
          rows={rows}
          rowKey={(r) => r.entity.id}
          csvName="delvecat-data-model-acceleration.csv"
          sortParam="sort"
          label="Data models and their acceleration"
          limit={200}
          rowClassName={(r) => (r.problem ? `row-flag row-flag-${PROBLEM[r.problem].level}` : undefined)}
          empty="No data model matches."
          columns={[
            {
              label: "Data model",
              value: (r) => r.entity.displayName ?? r.entity.name,
              render: (r) => <span className="name-cell"><Link to={entityPath(r.entity.id)}>{r.entity.displayName ?? r.entity.name}</Link><StackTag instance={r.stack} /></span>,
            },
            ...(multiStack ? [{ label: "Stack", value: (r: AccelRow) => r.stack, csvOnly: true }] : []),
            { label: "Accelerated", value: (r) => (r.accelerated ? "Yes" : "No") },
            {
              label: "Summary covers",
              title: "How far back the summary reaches (acceleration earliest time)",
              value: (r) => (r.accelerated ? earliestText(r.earliest) ?? "" : ""),
              render: (r) => (r.accelerated && r.earliest ? earliestText(r.earliest) : <span className="muted">—</span>),
            },
            {
              label: "Updated on",
              title: "The cron schedule that brings the summary up to date",
              value: (r) => (r.accelerated ? r.cron ?? "" : ""),
              render: (r) => (r.accelerated && r.cron ? <code>{r.cron}</code> : <span className="muted">—</span>),
              className: "nowrap",
            },
            {
              label: "Summary size",
              value: (r) => r.summary?.sizeMB,
              render: (r) => (r.summary?.sizeMB !== undefined ? mbText(r.summary.sizeMB) : <span className="muted">—</span>),
              className: "num",
            },
            {
              label: "Complete",
              title: "How much of the time the summary should cover it has built",
              value: (r) => r.summary?.completePercent,
              render: (r) => (r.summary?.completePercent !== undefined ? `${r.summary.completePercent}%` : <span className="muted">—</span>),
              className: "num",
            },
            {
              label: "Detections reading it",
              value: (r) => r.detections.length,
              render: (r) => <span title={names(r.detections) || undefined}>{r.detections.length}</span>,
              className: "num",
            },
            {
              label: "With summariesonly",
              title: "Detections that read it with summariesonly=true: they find only what the summary holds",
              value: (r) => r.detectionsSummariesOnly.length,
              render: (r) => <span title={names(r.detectionsSummariesOnly) || undefined}>{r.detectionsSummariesOnly.length}</span>,
              className: "num",
            },
            {
              label: "All readers",
              title: "Enabled searches of any kind (detections, reports, dashboards) that read it",
              value: (r) => r.readers.length,
              render: (r) => <span title={names(r.readers) || undefined}>{r.readers.length}</span>,
              className: "num",
            },
            {
              label: "Health",
              value: (r) => r.entity.health?.status ?? "",
              render: (r) => (r.entity.health ? <StatusLabel status={r.entity.health.status} /> : <span className="muted">—</span>),
            },
            {
              label: "Note",
              value: (r) => (r.problem ? PROBLEM[r.problem].text : ""),
              render: (r) => (r.problem ? <span title={PROBLEM[r.problem].why}>{PROBLEM[r.problem].text}</span> : <span className="muted">—</span>),
            },
          ]}
        />
      </section>
    </div>
  );
}
