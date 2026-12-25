import type { CatalogBundle } from "../generated/catalog";
import { buildSummary, OUTCOME_WORDS, partRows, STATUS_WORDS, type PartRow } from "../lib/buildReport";
import { fmtDuration } from "../lib/propertyFormat";
import type { BuildStatus } from "../lib/splunkBuild";
import { DataTable } from "./DataTable";

const ORDER = { failed: 0, partial: 1, skipped: 2, ok: 3 };
const MARK = { succeeded: "✔", partial: "⚠", partsFailed: "✖" } as const;

type Row = PartRow & { n: number };

/**
 * The build that made this catalog: how it ended, when, how long it took, what it found,
 * and every part it ran (in the order run) with its status, results and time.
 * ``status``: the Splunk app's build status, for who built it and a newer build that failed.
 */
export function LastBuild({ bundle, status }: { bundle: CatalogBundle; status?: BuildStatus | null }) {
  const rows: Row[] = partRows(bundle.ingestionReport ?? []).map((r, i) => ({ ...r, n: i + 1 }));
  if (!rows.length) return <p className="muted">This catalog does not record what its build ran.</p>;
  const s = buildSummary(bundle, rows);
  const multi = new Set(rows.map((r) => r.instance).filter(Boolean)).size > 1;
  // Stack names, as the instance cards show them (the id stays in the tooltip).
  const names = new Map(bundle.instances.map((i) => [i.id, i.name]));
  const stackName = (r: Row) => (r.instance ? names.get(r.instance) ?? r.instance : "");
  // A newer build that failed (or was not published) left this catalog in place.
  const newerFailed = status?.state === "failed" && (!status.finishedAt || status.finishedAt > bundle.generatedAt) ? status : null;
  const by = status?.state === "done" && status.user ? status.user : undefined;
  const tally = [
    `${s.counts.ok} read`,
    s.counts.partial ? `${s.counts.partial} partly read` : "",
    s.counts.skipped ? `${s.counts.skipped} skipped` : "",
    s.counts.failed ? `${s.counts.failed} failed` : "",
  ].filter(Boolean).join(", ");
  return (
    <div className="last-build">
      {newerFailed && (
        <p className="error">
          A newer build {newerFailed.reason === "smaller" ? "was not published" : "failed"}
          {newerFailed.finishedAt ? ` (${new Date(newerFailed.finishedAt).toLocaleString()})` : ""}: the catalog is still
          the one below.
        </p>
      )}
      <p className={`last-build-outcome outcome-${s.outcome}`}>
        <span aria-hidden="true">{MARK[s.outcome]} </span>
        <strong>{OUTCOME_WORDS[s.outcome]}</strong>
      </p>
      <dl className="last-build-facts">
        <div><dt>Built</dt><dd>{new Date(s.at).toLocaleString()}{by ? ` by ${by}` : ""}</dd></div>
        <div>
          <dt>Time taken</dt>
          <dd>
            {s.seconds === undefined ? "not recorded" : fmtDuration(s.seconds)}
            {s.partsTime && <span className="muted"> (the parts&apos; times added up)</span>}
            {!s.partsTime && s.builds > 1 && <span className="muted"> ({s.builds} builds and their merge, added up)</span>}
          </dd>
        </div>
        <div><dt>Results</dt><dd>{s.objects.toLocaleString()} objects</dd></div>
        <div><dt>Items run</dt><dd>{s.parts.toLocaleString()} ({tally})</dd></div>
      </dl>
      {s.counts.skipped > 0 && <p className="muted small">Skipped parts are usually products not installed or not visible to the builder.</p>}
      <details className="last-build-items" open={s.counts.failed + s.counts.partial > 0}>
        <summary>All {s.parts.toLocaleString()} items run, with status, results and time</summary>
      <DataTable<Row>
        rows={rows}
        rowKey={(r) => `${r.n}|${r.instance ?? ""}|${r.connector}`}
        csvName="delvecat-last-build.csv"
        label="Every item the last build ran, in the order run"
        columns={[
          { label: "#", value: (r) => r.n },
          { label: "Area", value: (r) => r.area },
          { label: "Item", value: (r) => r.part, render: (r) => <span title={r.connector}>{r.part}</span> },
          ...(multi ? [{ label: "Instance", value: stackName, render: (r: Row) => <span title={r.instance}>{stackName(r)}</span> }] : []),
          { label: "Status", value: (r) => ORDER[r.status], csv: (r) => STATUS_WORDS[r.status], render: (r) => <span className={`status status-${r.status}`}>{STATUS_WORDS[r.status]}</span> },
          { label: "Results", title: "Objects (or other counts) the item found", value: (r) => r.objects, render: (r) => (r.objects === undefined ? "—" : r.objects.toLocaleString()) },
          { label: "Time", value: (r) => r.seconds, csvLabel: "Time (s)", render: (r) => (r.seconds === undefined ? "—" : fmtDuration(r.seconds)) },
          { label: "Notes", value: (r) => r.reason ?? "" },
        ]}
      />
      </details>
    </div>
  );
}
