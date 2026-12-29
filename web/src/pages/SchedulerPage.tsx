import { useMemo } from "react";
import { byLabel } from "../lib/alpha";
import { Link } from "react-router-dom";
import { DataTable } from "../components/DataTable";
import { StackTag } from "../components/StackTag";
import { StatTile, StatTiles } from "../components/StatTile";
import { useCatalog } from "../lib/CatalogContext";
import { entityPath } from "../lib/routes";
import { schedulerLoad, secondsText, windowText, type SchedRow, type StackLoad } from "../lib/schedulerLoad";
import { useUrlState } from "../lib/urlState";
import "./SchedulerPage.css";

/** Searches named under each busy minute; the table at the end lists them all. */
const SHOW_NAMES = 5;
const mm = (m: number) => `:${String(m).padStart(2, "0")}`;
const nameOf = (r: SchedRow) => r.entity.displayName ?? r.entity.name;

function SearchLink({ r }: { r: SchedRow }) {
  return <span className="name-cell"><Link to={entityPath(r.entity.id)}>{nameOf(r)}</Link><StackTag instance={r.stack} /></span>;
}

/** Searches starting in each minute of the hour: 60 bars, the average as a dashed line. */
function MinuteChart({ load, stackName }: { load: StackLoad; stackName: string }) {
  const W = 720, H = 200;
  const pad = { l: 34, r: 8, t: 12, b: 26 };
  const plotW = W - pad.l - pad.r, plotH = H - pad.t - pad.b;
  const counts = load.byMinute;
  const max = Math.max(1, ...counts);
  const nice = [1, 2, 5, 10].map((m) => m * 10 ** Math.floor(Math.log10(max))).find((m) => m >= max) ?? max;
  const step = plotW / 60;
  const y = (v: number) => pad.t + plotH - (v / nice) * plotH;
  const total = counts.reduce((a, b) => a + b, 0);
  const avg = total / 60;
  const ticks = nice <= 2 ? [0, nice] : [0, nice / 2, nice];
  const busiest = load.busiest[0];
  const label = total
    ? `Searches starting in each minute of the hour on ${stackName}: ${total} starts in all, ${avg.toFixed(1)} a minute on average; the busiest minute is ${mm(busiest.minute)} with ${busiest.count}${load.busiest.length > 1 ? `, then ${load.busiest.slice(1, 3).map((b) => `${mm(b.minute)} with ${b.count}`).join(" and ")}` : ""}.`
    : `No search on ${stackName} has a schedule that could be read.`;
  return (
    <figure className="sched-chart">
      {/* On a narrow screen the chart keeps a readable size and scrolls sideways. */}
      <div className="sched-plot">
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label={label}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={pad.l} x2={pad.l + plotW} y1={y(t)} y2={y(t)} className="chart-grid" />
            <text x={pad.l - 6} y={y(t)} className="chart-axis" textAnchor="end" dominantBaseline="middle">{t}</text>
          </g>
        ))}
        {counts.map((c, m) => (
          c > 0 && (
            <rect key={m} x={pad.l + m * step + step * 0.12} width={step * 0.76} y={y(c)} height={Math.max(0, pad.t + plotH - y(c))}
              className={`sched-bar${c >= 2 * avg && c === max ? " sched-bar-peak" : ""}`}>
              <title>{`${mm(m)}: ${c} search${c === 1 ? "" : "es"} start`}</title>
            </rect>
          )
        ))}
        {total > 0 && <line x1={pad.l} x2={pad.l + plotW} y1={y(avg)} y2={y(avg)} className="sched-avg" />}
        {[0, 10, 20, 30, 40, 50, 59].map((m) => (
          <text key={m} x={pad.l + m * step + step / 2} y={H - 8} className="chart-axis" textAnchor="middle">{mm(m)}</text>
        ))}
      </svg>
      </div>
      <figcaption className="muted small">
        Each bar is a minute of the hour (:00 to :59); its height is how many enabled scheduled searches start in it. A search
        that runs every 15 minutes counts in four minutes. The dashed line is the average ({avg.toFixed(1)} a minute); the busiest minute is drawn
        in orange when it has at least twice the average.
      </figcaption>
      <details className="sched-table">
        <summary>Show as a table</summary>
        <div className="table-wrap">
          <table className="mini-table">
            <caption className="visually-hidden">Searches starting in each minute of the hour</caption>
            <thead><tr><th scope="col">Minute</th><th scope="col" className="num">Searches starting</th></tr></thead>
            <tbody>
              {counts.map((c, m) => <tr key={m}><th scope="row">{mm(m)}</th><td className="num">{c}</td></tr>)}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}

function StackSection({ load, multiStack, stackName }: { load: StackLoad; multiStack: boolean; stackName: string }) {
  const heavy = useMemo(() => load.rows.filter((r) => r.dailySecs !== undefined).sort((a, b) => b.dailySecs! - a.dailySecs!), [load]);
  const trouble = useMemo(() => load.rows.filter((r) => (r.skipped ?? 0) > 0 || (r.failed ?? 0) > 0)
    .sort((a, b) => (b.skipped ?? 0) + (b.failed ?? 0) - (a.skipped ?? 0) - (a.failed ?? 0)), [load]);
  const busiest = load.busiest[0];
  const win = windowText(load.window);
  const slug = load.stack.replace(/[^\w-]+/g, "_");
  return (
    <>
      <StatTiles label={`Scheduler load${multiStack ? ` on ${stackName}` : ""}`}>
        <StatTile value={load.rows.length} label="scheduled searches" note="Enabled, with a schedule" />
        <StatTile value={busiest ? mm(busiest.minute) : "—"} label="busiest minute"
          note={busiest ? `${busiest.count} search${busiest.count === 1 ? "" : "es"} start in it` : "No schedule could be read"} />
        <StatTile value={load.hasRuns ? load.skipped : "—"} label="skipped runs"
          note={load.hasRuns ? `In ${win}` : "The build did not read the scheduler log"} severity={load.skipped ? "warning" : undefined} />
        <StatTile value={load.hasRuns ? load.failed : "—"} label="failed runs"
          note={load.hasRuns ? `In ${win}` : "The build did not read the scheduler log"} severity={load.failed ? "critical" : undefined} />
      </StatTiles>

      <section>
        <h2>Starts by minute of the hour</h2>
        <MinuteChart load={load} stackName={stackName} />
        {load.unreadable > 0 && <p className="muted small">{load.unreadable} search{load.unreadable === 1 ? "'s schedule" : "es' schedules"} could not be read and {load.unreadable === 1 ? "is" : "are"} left out of the chart.</p>}
      </section>

      <div className="usage-grid">
        <section>
          <h2>Busiest minutes</h2>
          <p className="muted small">
            Searches starting in the same minute compete for the search head&apos;s search slots: some start late or are skipped.
            A schedule window (or allow_skew) lets the scheduler move a search to a quieter minute.
          </p>
          {load.busiest.length ? (
            <ol className="sched-busiest">
              {load.busiest.map((b) => (
                <li key={b.minute}>
                  <strong>{mm(b.minute)}</strong> <span className="muted">({b.count} search{b.count === 1 ? "" : "es"})</span>:{" "}
                  {b.searches.slice(0, SHOW_NAMES).map((r, i) => (
                    <span key={r.entity.id}>{i > 0 && ", "}<Link to={entityPath(r.entity.id)}>{nameOf(r)}</Link>{r.movable && <span className="muted"> (can move)</span>}</span>
                  ))}
                  {b.searches.length > SHOW_NAMES && <span className="muted"> and {b.searches.length - SHOW_NAMES} more</span>}
                </li>
              ))}
            </ol>
          ) : <p className="muted">No schedule could be read.</p>}
        </section>
        <section>
          <h2>How often they run</h2>
          <table className="mini-table">
            <caption className="visually-hidden">Scheduled searches by how often they run</caption>
            <thead><tr><th scope="col">Runs</th><th scope="col" className="num">Searches</th></tr></thead>
            <tbody>
              {load.byFrequency.map((f) => <tr key={f.label}><th scope="row">{f.label}</th><td className="num">{f.count}</td></tr>)}
            </tbody>
          </table>
        </section>
      </div>

      {load.hasRuns && (
        <section>
          <h2>Skipped and failed runs <span className="muted">({trouble.length})</span></h2>
          <p className="muted small">
            From the scheduler&apos;s log over {win}. A skipped run did not happen at all (usually because too many searches
            were running at once), so whatever it should have found is missed.
          </p>
          <DataTable<SchedRow>
            rows={trouble}
            rowKey={(r) => r.entity.id}
            csvName={`delvecat-scheduler-problems-${slug}.csv`}
            label="Searches with skipped or failed runs"
            empty={`No search was skipped or failed in ${win}.`}
            initialSort={{ column: 2, dir: "descending" }}
            columns={[
              { label: "Search", value: nameOf, render: (r) => <SearchLink r={r} /> },
              { label: "Runs", value: (r) => r.runs, className: "num" },
              { label: "Skipped", value: (r) => r.skipped, className: "num" },
              { label: "Failed", value: (r) => r.failed, className: "num" },
              {
                label: "Why skipped",
                className: "sched-reasons",
                value: (r) => Object.entries(r.skipReasons ?? {}).map(([k, v]) => `${k} (${v})`).join("; "),
                render: (r) => {
                  const reasons = Object.entries(r.skipReasons ?? {});
                  if (!reasons.length) return <span className="muted">—</span>;
                  return <ul className="plain-list small">{reasons.map(([k, v]) => <li key={k}>{k} ({v})</li>)}</ul>;
                },
              },
            ]}
          />
        </section>
      )}

      {heavy.length > 0 && (
        <section>
          <h2>Heaviest searches by run time</h2>
          <p className="muted small">
            Search time a day is the average run time (from the scheduler&apos;s log over {win}) times how many times a day
            the schedule runs it: a rough measure of how much of the search head each search takes.
          </p>
          <DataTable<SchedRow>
            rows={heavy}
            rowKey={(r) => r.entity.id}
            csvName={`delvecat-scheduler-runtime-${slug}.csv`}
            label="Scheduled searches by search time a day"
            limit={25}
            initialSort={{ column: 4, dir: "descending" }}
            columns={[
              { label: "Search", value: nameOf, render: (r) => <SearchLink r={r} /> },
              { label: "Average run", value: (r) => r.avgRuntimeSecs, render: (r) => secondsText(r.avgRuntimeSecs!), className: "num" },
              { label: "Longest run", value: (r) => r.maxRuntimeSecs, render: (r) => (r.maxRuntimeSecs !== undefined ? secondsText(r.maxRuntimeSecs) : "—"), className: "num" },
              { label: "Runs a day", value: (r) => r.perDay, csv: (r) => Math.round(r.perDay! * 1000) / 1000, render: (r) => (r.perDay! >= 1 ? Math.round(r.perDay!).toLocaleString() : r.perDay!.toFixed(2)), className: "num" },
              { label: "Search time a day", value: (r) => r.dailySecs, render: (r) => secondsText(r.dailySecs!), className: "num" },
            ]}
          />
        </section>
      )}

      <section>
        <h2>All scheduled searches <span className="muted">({load.rows.length})</span></h2>
        <DataTable<SchedRow>
          rows={load.rows}
          rowKey={(r) => r.entity.id}
          csvName={`delvecat-scheduled-searches-${slug}.csv`}
          label="Every enabled scheduled search"
          limit={100}
          initialSort={{ column: 0 }}
          columns={[
            { label: "Search", value: nameOf, render: (r) => <SearchLink r={r} /> },
            { label: "Schedule", title: "Its cron schedule (minute, hour, day of month, month, day of week)", value: (r) => r.cron, render: (r) => <code>{r.cron}</code>, className: "nowrap" },
            { label: "How often", value: (r) => r.frequency },
            {
              label: "Starts at",
              title: "Minutes of the hour it starts in",
              value: (r) => r.minutes?.map(mm).join(" ") ?? "",
              render: (r) => (r.minutes ? (r.minutes.length > 6 ? `${r.minutes.length} minutes an hour` : r.minutes.map(mm).join(" ")) : <span className="muted">not understood</span>),
            },
            { label: "Can move", title: "A schedule window or allow_skew lets the scheduler start it later when it is busy", value: (r) => (r.movable ? "Yes" : "No") },
            ...(load.hasRuns ? [
              { label: "Skipped", value: (r: SchedRow) => r.skipped, className: "num" },
              { label: "Failed", value: (r: SchedRow) => r.failed, className: "num" },
            ] : []),
          ]}
        />
      </section>
    </>
  );
}

/** When in the hour each stack's scheduled searches start, and what the scheduler made of them. */
export function SchedulerPage() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const loads = useMemo(() => schedulerLoad(catalog), [catalog]);
  const nameOfStack = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const current = loads.find((l) => l.stack === params.get("stack")) ?? loads[0];
  const multiStack = loads.length > 1;

  return (
    <div className="stack">
      <div>
        <h1>Scheduler load</h1>
        <p className="lede">
          When in the hour each stack&apos;s scheduled searches start, how often they run, and which were skipped or failed.
          Searches that pile up in the same minute are the usual reason runs are skipped or start late.
        </p>
      </div>
      {!current ? (
        <p className="muted">This catalog has no enabled scheduled search.</p>
      ) : (
        <>
          {multiStack && (
            <div className="filters sched-pick">
              <label>Stack{" "}
                <select value={current.stack} onChange={(e) => update({ stack: e.target.value })}>
                  {byLabel(loads, (l) => nameOfStack(l.stack)).map((l) => <option key={l.stack} value={l.stack}>{nameOfStack(l.stack)} ({l.rows.length})</option>)}
                </select>
              </label>
            </div>
          )}
          <StackSection key={current.stack} load={current} multiStack={multiStack} stackName={nameOfStack(current.stack)} />
        </>
      )}
    </div>
  );
}
