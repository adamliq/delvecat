import { useMemo } from "react";
import { sortOptions } from "../lib/alpha";
import { Link } from "react-router-dom";
import { DataTable, type Column } from "../components/DataTable";
import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { downloadText } from "../lib/health";
import {
  age, choices, counts, COVERAGE_LABELS, evidence, exposureRows, filterRows, REST_TYPE, STATUS_LABELS, stackCoverage, WEB_TYPE,
  type ExposureRow, type MatchStatus,
} from "../lib/restExposure";
import { entityPath } from "../lib/routes";
import { onTabKeys } from "../lib/tabKeys";
import { useHistoryParams } from "../lib/urlState";
import "./RestExposurePage.css";

const VIEWS = [["combined", "Combined"], ["rest", "REST definitions"], ["web", "Web rules"]] as const;
type View = (typeof VIEWS)[number][0];
const p = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const list = (v: unknown) => (Array.isArray(v) ? (v as unknown[]).map(String) : v == null ? [] : [String(v)]);
const tone = (s: string) => (s === "complete" || s === "empty" ? "good" : s === "partial" ? "warning" : "critical");

function Obj({ id, text }: { id?: string; text?: string }) {
  if (!text) return <span className="muted">—</span>;
  return id ? <Link to={entityPath(id)}>{text}</Link> : <span>{text}</span>;
}

/** REST definitions, the Splunk Web rules that expose them, and which methods each allows. */
export function RestExposurePage() {
  const { catalog } = useCatalog();
  const bundle = catalog.bundle;
  const [params, setParams] = useHistoryParams();
  const view: View = (VIEWS.map((v) => v[0]) as string[]).includes(params.get("view") ?? "") ? (params.get("view") as View) : "combined";
  const f = { stack: params.get("stack") ?? "", app: params.get("app") ?? "", method: params.get("method") ?? "", status: params.get("status") ?? "" };
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v); else next.delete(k);
    setParams(next);
  };

  const coverage = useMemo(() => stackCoverage(bundle), [bundle]);
  const all = useMemo(() => exposureRows(bundle), [bundle]);
  const rows = useMemo(() => filterRows(all, f), [all, f.stack, f.app, f.method, f.status]); // eslint-disable-line react-hooks/exhaustive-deps
  const opts = useMemo(() => choices(all), [all]);
  // Definitions and rules in the filtered combined rows: the Match filter (and Method, for
  // definitions, which have no methods of their own) only applies to them through those rows.
  const shown = useMemo(() => new Set(rows.flatMap((r) => [r.restId, r.webId]).filter(Boolean) as string[]), [rows]);
  const defs = useMemo(() => bundle.entities.filter((e) => e.type === REST_TYPE
    && (!f.stack || e.instance === f.stack) && (!f.app || e.app === f.app)
    && (!(f.status || f.method) || shown.has(e.id))), [bundle, f.stack, f.app, f.status, f.method, shown]);
  const rules = useMemo(() => bundle.entities.filter((e) => e.type === WEB_TYPE
    && (!f.stack || e.instance === f.stack) && (!f.app || e.app === f.app)
    && (!f.method || list(p(e).methodsNormalised).includes(f.method))
    && (!f.status || shown.has(e.id))), [bundle, f.stack, f.app, f.method, f.status, shown]);
  const n = counts(rows);
  // One stack with REST data: its name in every row says nothing (the collection result names it).
  const multiStack = new Set([...coverage.map((c) => c.stack), ...all.map((r) => r.stack)]).size > 1;
  const stackName = (id: string) => bundle.instances.find((i) => i.id === id)?.name ?? id;

  if (!coverage.length && !all.length) {
    return (
      <div className="page rest-exposure-page">
        <h1>REST exposure</h1>
        <p>
          This catalog has no REST definitions or Splunk Web exposure rules. Build with the part <em>REST definitions
          (restmap.conf) and Splunk Web exposure rules</em> (<Link to="/build">Build</Link>) on each search-head stack.
        </p>
      </div>
    );
  }

  const combinedColumns: Column<ExposureRow>[] = [
    { label: "Stack", csvOnly: !multiStack, value: (r) => r.stackName },
    { label: "REST app", value: (r) => r.restApp },
    { label: "Route", value: (r) => (r.path ? `/services/${r.path}` : r.expression ?? r.restStanza), render: (r) => r.path ? <Obj id={r.restId} text={`/services/${r.path}`} /> : <Obj id={r.restId} text={r.restStanza} /> },
    { label: "Handler", value: (r) => r.handler?.stanza, render: (r) => <Obj id={r.handler?.id} text={r.handler?.stanza} /> },
    { label: "Web app", value: (r) => r.webApp },
    { label: "Pattern", value: (r) => r.pattern, render: (r) => <Obj id={r.webId} text={r.pattern} /> },
    { label: "Methods", value: (r) => r.methods.join(" ") + (r.methodSource === "default" ? " (default)" : "") },
    { label: "Match", className: "rx-match", value: (r) => STATUS_LABELS[r.status], render: (r) => <span className={`status-label status-${r.status === "exact" || r.status === "wildcard" ? "good" : r.status === "indeterminate" ? "warning" : "unknown"}`}>{STATUS_LABELS[r.status]}</span> },
    { label: "Reason", className: "rx-reason", value: (r) => r.reason },
    // The stack's collection result, the same on each of its rows: shown once above, kept in the CSV.
    { label: "Coverage", csvOnly: true, value: (r) => r.coverage },
  ];
  const restColumns: Column<Entity>[] = [
    { label: "Stack", csvOnly: !multiStack, value: (e) => stackName(e.instance) },
    { label: "App", value: (e) => e.app },
    { label: "Owner", value: (e) => e.owner },
    { label: "Stanza", value: (e) => e.name, render: (e) => <Link to={entityPath(e.id)}>{e.name}</Link> },
    { label: "Type", value: (e) => String(p(e).stanzaType ?? "") },
    { label: "Routes", value: (e) => ((p(e).routes as { path?: string }[] | undefined) ?? []).map((r) => r.path ? `/services/${r.path}` : "").join(" ") },
    { label: "Match / members", value: (e) => [p(e).match, p(e).members].filter(Boolean).join(" · ") },
    { label: "Handler", value: (e) => [p(e).handler, p(e).handlerfile].filter(Boolean).join(" ") },
    { label: "Handler actions", value: (e) => String(p(e).handleractions ?? "") },
    { label: "Capability", className: "rx-kv", value: (e) => Object.entries(p(e)).filter(([k]) => k === "capability" || k.startsWith("capability.")).map(([k, v]) => `${k}=${String(v)}`).join(" ") },
    { label: "Authentication", className: "rx-kv", value: (e) => ["requireAuthentication", "passSystemAuth", "passPayload"].filter((k) => p(e)[k] != null).map((k) => `${k}=${String(p(e)[k])}`).join(" ") || "unknown" },
    { label: "Disabled", value: (e) => (e.disabled ? "yes" : "no") },
    { label: "Web rules matching", value: (e) => ((p(e).exposure as { status: string }[] | undefined) ?? []).filter((r) => r.status === "exact" || r.status === "wildcard").length },
    { label: "Warnings", value: (e) => [...list(p(e).warnings), ...list(p(e).unresolvedMembers).map((m) => `unresolved member ${m}`)].join("; ") },
  ];
  const webColumns: Column<Entity>[] = [
    { label: "Stack", csvOnly: !multiStack, value: (e) => stackName(e.instance) },
    { label: "App", value: (e) => e.app },
    { label: "Stanza", value: (e) => e.name, render: (e) => <Link to={entityPath(e.id)}>{e.name}</Link> },
    { label: "Pattern", value: (e) => String(p(e).pattern ?? "") },
    { label: "Methods as written", value: (e) => String(p(e).methods ?? "") },
    { label: "Methods", value: (e) => list(p(e).methodsNormalised).join(" ") },
    { label: "Method source", value: (e) => String(p(e).methodSource ?? "") },
    { label: "Routes matched", value: (e) => ((p(e).exposure as { restId?: string }[] | undefined) ?? []).filter((r) => r.restId).length },
    { label: "Disabled", value: (e) => (e.disabled ? "yes" : "no") },
    { label: "Warnings", value: (e) => list(p(e).warnings).join("; ") },
  ];

  const select = (key: keyof typeof f, label: string, options: [string, string][]) => (
    <label className="sort">
      {label}
      <select value={f[key]} onChange={(e) => set(key, e.target.value)}>
        <option value="">All</option>
        {options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
      </select>
    </label>
  );

  return (
    <div className="page rest-exposure-page">
      <h1>REST exposure</h1>
      <p className="lede">
        The REST routes each search-head stack defines (restmap.conf), the Splunk Web rules that match them
        (web.conf <code>[expose:*]</code>) and the HTTP methods each matching rule allows. A match documents configured
        proxy access; actual access also depends on the running handler, authentication and authorisation. No route is
        called inaccessible because no rule was observed for it: an unmatched rule may target a built-in endpoint.
      </p>

      <section className="card" aria-labelledby="rx-coverage">
        <h2 id="rx-coverage">Collection result</h2>
        <div className="table-wrap">
          <table className="mini-table">
            <caption className="visually-hidden">Collection result for each stack and source</caption>
            <thead><tr><th scope="col">Stack</th><th scope="col">Source</th><th scope="col">Result</th><th scope="col">Rows</th><th scope="col">Snapshot</th><th scope="col">Search head</th><th scope="col">Notes</th></tr></thead>
            <tbody>
              {coverage.flatMap((c) => (["restmap", "web"] as const).map((src) => {
                const s = c.sources[src];
                const attempt = c.lastAttempt?.sources?.[src];
                return (
                  <tr key={`${c.stack}-${src}`}>
                    <td>{c.stackName}</td>
                    <td>{src === "restmap" ? "restmap.conf" : "web.conf [expose:*]"}</td>
                    <td><span className={`status-label status-${tone(s?.status ?? "failed")}`}>{COVERAGE_LABELS[s?.status ?? ""] ?? s?.status ?? "not collected"}</span></td>
                    <td>{s?.rows ?? "—"}</td>
                    <td title={c.snapshotId}>{c.observedAt ? `${new Date(c.observedAt).toLocaleString()} (${age(c.observedAt)} ago)` : "—"}</td>
                    <td>{s?.respondedBy ?? "unknown"}</td>
                    <td className="small">
                      {c.carried && attempt && <div className="error">Last refresh {attempt.status}{attempt.error ? `: ${attempt.error}` : ""} ({c.lastAttempt?.observedAt ? new Date(c.lastAttempt.observedAt).toLocaleString() : ""}); the previous successful snapshot is shown.</div>}
                      {s?.error && <div>{s.error}</div>}
                      {(s?.warnings ?? []).map((w, i) => <div key={i}>{w}</div>)}
                      {s?.scope && <div className="muted">{s.scope}; {s.pages ?? 0} page{s.pages === 1 ? "" : "s"}</div>}
                    </td>
                  </tr>
                );
              }))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="lineage-controls rx-filters filter-bar" role="group" aria-label="Filters">
        {select("stack", "Stack", sortOptions(opts.stacks))}
        {select("app", "App (REST or Web)", sortOptions(opts.apps.map((a) => [a, a])))}
        {select("method", "Method", sortOptions(opts.methods.map((m) => [m, m])))}
        {select("status", "Match", (Object.keys(STATUS_LABELS) as MatchStatus[]).map((s) => [s, STATUS_LABELS[s]]))}
      </div>
      <p className="small" role="status">
        {defs.length.toLocaleString()} REST definition{defs.length === 1 ? "" : "s"} · {rules.length.toLocaleString()} Web rule{rules.length === 1 ? "" : "s"} ·{" "}
        {n.relationships.toLocaleString()} row{n.relationships === 1 ? "" : "s"} in the combined table, {n.matches.toLocaleString()} of them matches
      </p>

      <div className="tabs topo-tabs" role="tablist" aria-label="Views" onKeyDown={onTabKeys}>
        {VIEWS.map(([id, label]) => (
          <button key={id} id={`rx-tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls="rx-panel" tabIndex={view === id ? 0 : -1}
            className={view === id ? "tab active" : "tab"} onClick={() => set("view", id === "combined" ? "" : id)}>{label}</button>
        ))}
      </div>
      <div id="rx-panel" role="tabpanel" aria-labelledby={`rx-tab-${view}`}>

      {view === "combined" && (
        <>
          <div className="actions">
            <button type="button" className="btn" disabled={!rows.length}
              onClick={() => downloadText("delvecat-rest-exposure-evidence.json", JSON.stringify(evidence(bundle, rows), null, 2), "application/json")}>
              Download evidence (JSON)
            </button>
          </div>
          <DataTable rows={rows} columns={combinedColumns} rowKey={(r) => r.key} csvName="delvecat-rest-exposure.csv" label="REST routes and the Web rules that match them" limit={200}
            empty={<p className="muted">No row matches these filters.</p>} />
        </>
      )}
      {view === "rest" && (
        <DataTable rows={defs} columns={restColumns} rowKey={(e) => e.id} csvName="delvecat-rest-definitions.csv" label="REST definitions" limit={200}
          empty={<p className="muted">No REST definition matches these filters.</p>} />
      )}
      {view === "web" && (
        <DataTable rows={rules} columns={webColumns} rowKey={(e) => e.id} csvName="delvecat-web-expose-rules.csv" label="Splunk Web expose rules" limit={200}
          empty={<p className="muted">No Web rule matches these filters.</p>} />
      )}
      </div>
    </div>
  );
}
