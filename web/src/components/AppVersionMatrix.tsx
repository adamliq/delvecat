/**
 * The Stacks page's Apps tab: which version of each app runs on each stack and deployment
 * server, flagged where it differs, is behind Splunkbase or is not listed for the stack's
 * Splunk version. The model is lib/appVersionMatrix.
 */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import { downloadCsvRows } from "../lib/health";
import { plural } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { useUrlFlag, useUrlText } from "../lib/urlText";
import { useHistoryParams } from "../lib/urlState";
import { FLAG_LABEL, filterRows, matrixCsv, versionMatrix, type CellFlag, type VersionCell } from "../lib/appVersionMatrix";
import "./AppVersionMatrix.css";

const ROWS = 300;

/** A cell's colour: the worst of its flags. */
function tone(flags: CellFlag[]): string {
  if (flags.includes("failed") || flags.includes("incompatible")) return "critical";
  if (flags.includes("behind") || flags.includes("differs") || flags.includes("duplicate")) return "warn";
  if (flags.includes("unused")) return "idle";
  return "";
}

const MARK: Record<CellFlag, string> = { differs: "≠", behind: "↑", incompatible: "✖", failed: "✖", unused: "∅", duplicate: "+" };

export function AppVersionMatrix({ catalog }: { catalog: Catalog }) {
  const m = useMemo(() => versionMatrix(catalog), [catalog]);
  const [q, setQ] = useUrlText("appq");
  const [flagged, setFlagged] = useUrlFlag("appflagged");
  const [own, setOwn] = useUrlFlag("appown");
  const [params, setParams] = useHistoryParams();
  const source = ["splunkbase", "private"].includes(params.get("appsource") ?? "") ? params.get("appsource")! : "";
  const setSource = (v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set("appsource", v); else n.delete("appsource"); return n; }, { replace: true });
  const rows = useMemo(() => filterRows(m.rows, { q, flagged, source, builtIn: own }), [m, q, flagged, source, own]);
  const [exporting, setExporting] = useState(false);
  const total = useMemo(() => filterRows(m.rows, { builtIn: own }).length, [m, own]);

  if (m.columns.length < 2) {
    return <p className="muted">One stack and no deployment server: build or import another stack (or a deployment server) to compare app versions.</p>;
  }
  const cellTitle = (c: VersionCell) => [c.version ? `version ${c.version}` : "version not known", c.clients !== undefined ? `on ${plural(c.clients, "client")}` : "", ...c.flags.map((f) => FLAG_LABEL[f]),
    ...(c.others ?? []).map((o) => `also ${o.entity.name} ${o.version ?? "?"}`)].filter(Boolean).join(", ");
  return (
    <div className="app-versions">
      <h2 className="visually-hidden">Apps</h2>
      <p className="muted small">
        One row per app (matched by its Splunkbase id where the Splunkbase Version Catalog knows it, else by folder name), one column per stack (the
        apps installed there) and per deployment server or tier (the deployment apps it serves).
      </p>
      <div className="filters app-versions-filters">
        <label>Find <input type="search" value={q} placeholder="App, folder or Splunkbase title" onChange={(e) => setQ(e.target.value)} /></label>
        <label className="filter-fit">Apps
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="">All</option>
            <option value="splunkbase">On Splunkbase</option>
            <option value="private">Private (not on Splunkbase)</option>
          </select>
        </label>
        <label><input type="checkbox" checked={flagged} onChange={(e) => setFlagged(e.target.checked)} /> Only differences and problems</label>
        <label><input type="checkbox" checked={own} onChange={(e) => setOwn(e.target.checked)} /> Splunk&apos;s own apps too</label>
        <span className="muted small" role="status">{plural(rows.length, "app")}{rows.length !== total ? ` of ${total.toLocaleString()}` : ""}</span>
        <button type="button" className="btn btn-small" disabled={!rows.length || exporting} onClick={() => {
          setExporting(true);
          const csv = matrixCsv(m);
          void downloadCsvRows("delvecat-app-versions.csv", csv.header, rows, csv.row).finally(() => setExporting(false));
        }}>Download CSV</button>
      </div>
      <div className="table-wrap app-versions-wrap">
        <table className="mini-table app-versions-table"><caption className="visually-hidden">App versions by stack and deployment server</caption>
          <thead>
            <tr>
              <th scope="col">App</th>
              {m.columns.map((c) => (
                <th key={c.id} scope="col">
                  {c.kind === "deployment" ? c.label.replace(/ \(deployment apps\)$/, "") : c.label}
                  <div className="muted small">{c.kind === "deployment" ? `deployment apps${c.tier !== undefined ? `, tier ${c.tier}` : ""}` : c.machine ? `${c.machine}'s own apps` : c.splunkVersion ? `Splunk ${c.splunkVersion}` : "stack"}</div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, ROWS).map((r) => (
              <tr key={r.key}>
                <th scope="row">
                  {r.label}
                  {r.names.some((n) => n !== r.label) && <div className="muted small">{r.names.join(", ")}</div>}
                  {r.splunkbase?.latestVersion && <div className="muted small">Splunkbase {r.splunkbase.latestVersion}</div>}
                </th>
                {m.columns.map((col) => {
                  const c = r.cells.get(col.id);
                  if (!c) return <td key={col.id} className="muted app-cell"><span aria-hidden="true">·</span><span className="visually-hidden">not there</span></td>;
                  return (
                    <td key={col.id} className={`app-cell ${tone(c.flags)}`}>
                      <Link to={entityPath(c.entity.id)} title={cellTitle(c)}>{c.version ?? "?"}</Link>
                      {c.flags.length > 0 && (
                        <span className="app-cell-flags"><span aria-hidden="true"> {c.flags.map((f) => MARK[f]).join("")}</span><span className="visually-hidden"> {c.flags.map((f) => FLAG_LABEL[f]).join("; ")}</span></span>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > ROWS && <p className="small muted">The first {ROWS} shown; filter to narrow (the CSV has them all).</p>}
      <p className="small muted">
        <span className="app-key warn">≠ amber</span> a version other than the row&apos;s most common one; <span className="app-key warn">↑ amber</span> behind
        Splunkbase&apos;s latest; <span className="app-key critical">✖ red</span> not listed by Splunkbase for the stack&apos;s Splunk version, or failed to
        install on clients; <span className="app-key warn">+ amber</span> two folders on one stack are the same app (both listed in the cell&apos;s title and the CSV);
        <span className="app-key idle">∅ grey</span> a deployment app no server class deploys; · not there; ? version not known. A deployment server&apos;s or heavy
        forwarder&apos;s own apps are a column of their own, not counted towards the most common version.
        Splunkbase facts need the Splunkbase Version Catalog app on the stack (Build, part <em>Splunkbase</em>).
      </p>
    </div>
  );
}
