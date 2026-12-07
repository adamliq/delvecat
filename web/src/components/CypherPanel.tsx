import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import { CYPHER_EXAMPLES, CypherError, isNodeValue, isRelValue, runCypher, type CypherResult } from "../lib/cypher";
import { typeLabel } from "../lib/labels";
import { entityPath, searchPath } from "../lib/routes";
import type { Entity } from "../generated/catalog";

const MAX_SHOWN = 500;

/** A value in a result cell: objects link to their pages, lists are listed. */
function Cell({ v }: { v: unknown }) {
  if (v === null || v === undefined) return <span className="muted">null</span>;
  if (isNodeValue(v)) {
    const e = v as Entity;
    const to = (e.type as string) === "deploymentServer" ? searchPath({ instance: e.instance }) : entityPath(e.id);
    return <><span className="muted rel-type">{(e.type as string) === "deploymentServer" ? "Deployment server" : typeLabel(e.type)}</span> <Link to={to}>{e.displayName ?? e.name}</Link></>;
  }
  if (isRelValue(v)) return <code>{v.type}</code>;
  if (Array.isArray(v)) {
    if (!v.length) return <span className="muted">[]</span>;
    return <span className="cypher-list">{v.slice(0, 50).map((x, i) => <span key={i}>{i > 0 && ", "}<Cell v={x} /></span>)}{v.length > 50 ? ` … ${v.length - 50} more` : ""}</span>;
  }
  if (typeof v === "number") return <span className="num">{v.toLocaleString()}</span>;
  if (typeof v === "boolean") return <>{String(v)}</>;
  return <>{String(v)}</>;
}

const csvText = (v: unknown): string => {
  if (v === null || v === undefined) return "";
  if (isNodeValue(v)) return (v as Entity).name;
  if (isRelValue(v)) return v.type;
  if (Array.isArray(v)) return v.map(csvText).join("; ");
  return String(v);
};

/** A window to query the catalog's graph in Cypher, its results as a table or in the graph. */
export function CypherPanel({ catalog, query, setQuery, onShow, docked }: {
  catalog: Catalog; query: string; setQuery: (q: string) => void; onShow: (ids: string[], key: string) => void;
  /** Over the graph, as Neo4j Browser: a query bar, its result as Graph (drawn) or Table. */
  docked?: boolean;
}) {
  const [text, setText] = useState(query || CYPHER_EXAMPLES[0].query);
  const [result, setResult] = useState<CypherResult | null>(null);
  const [error, setError] = useState<{ message: string; at?: number } | null>(null);
  const [running, setRunning] = useState(false);
  const [tab, setTab] = useState<"graph" | "table">("table");
  const run = (q = text) => {
    setRunning(true); setError(null);
    // Let "Running…" show before the work.
    setTimeout(() => {
      lastRun.current = q;
      try {
        const r = runCypher(catalog, q);
        setResult(r); setQuery(q);
        // Docked: objects found are drawn at once (the Graph tab); else the table.
        if (docked && r.nodeIds.length) { onShow(r.nodeIds, `${q}|${r.ms}|${Date.now()}`); setTab("graph"); } else setTab("table");
      } catch (e) {
        setResult(null);
        setError(e instanceof CypherError ? { message: e.message, at: e.at } : { message: String(e) });
      } finally { setRunning(false); }
    }, 10);
  };
  // A link with a query in it runs it, also one followed while the page is open (not the
  // query this window just ran and put in the address).
  const lastRun = useRef<string | null>(null);
  useEffect(() => {
    if (query && query !== lastRun.current) { setText(query); run(query); }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);
  const where = error?.at !== undefined ? (() => {
    const before = text.slice(0, error.at);
    const line = before.split("\n").length, col = error.at - before.lastIndexOf("\n");
    return ` (line ${line}, column ${col})`;
  })() : "";
  const download = () => {
    if (!result) return;
    const esc = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
    const body = [result.columns.map(esc).join(","), ...result.rows.map((r) => r.map((v) => esc(csvText(v))).join(","))].join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([body], { type: "text/csv" }));
    a.download = "delvecat-query.csv"; a.click(); URL.revokeObjectURL(a.href);
  };

  return (
    <section className={`cypher${docked ? " docked" : ""}`} aria-labelledby="cypher-h">
      <h2 id="cypher-h" className={docked ? "visually-hidden" : undefined}>Query in Cypher</h2>
      {(() => {
        const help = <>Objects are nodes labelled with their type (<code>:index</code>, <code>:savedSearch</code>, <code>:role</code>, <code>:deploymentServer</code>…), relationships are typed (<code>reads</code>, <code>uses</code>, <code>contains</code>, <code>grantsAccess</code>, <code>memberOf</code>, <code>inherits</code>, <code>owns</code>, <code>has</code>, <code>clientOf</code>…), in the direction the graph draws them. Read-only: MATCH, WHERE, RETURN, ORDER BY, SKIP, LIMIT; Ctrl+Enter runs it.</>;
        const examples = (
          <label className="sort">Examples
            <select value="" onChange={(e) => { const ex = CYPHER_EXAMPLES[Number(e.target.value)]; if (ex) { setText(ex.query); run(ex.query); } }}>
              <option value="">Pick one…</option>
              {CYPHER_EXAMPLES.map((ex, i) => <option key={ex.title} value={i}>{ex.title}</option>)}
            </select>
          </label>
        );
        return docked
          ? <div className="cypher-bar">{examples}<details className="cypher-syntax small muted"><summary>Cypher here</summary><p>{help}</p></details></div>
          : <><p className="muted small">{help}</p><div className="cypher-bar">{examples}</div></>;
      })()}
      <textarea className="cypher-text" value={text} onChange={(e) => setText(e.target.value)} rows={Math.min(10, Math.max(docked ? 2 : 3, text.split("\n").length + (docked ? 0 : 1)))}
        spellCheck={false} aria-label="Cypher query" aria-describedby={error ? "cypher-error" : undefined}
        onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); if (text.trim()) run(); } }} />
      <div className="cypher-actions">
        <button type="button" className="btn btn-primary btn-small" onClick={() => run()} disabled={running || !text.trim()} title={text.trim() ? undefined : "Type a query, or pick an example"}>{running ? "Running…" : "Run"}</button>
        {!docked && result && result.nodeIds.length > 0 && (
          <button type="button" className="btn btn-small" onClick={() => onShow(result.nodeIds, `${text}|${result.ms}|${Date.now()}`)}>
            Show {Math.min(400, result.nodeIds.length).toLocaleString()} object{result.nodeIds.length === 1 ? "" : "s"} in the graph
          </button>
        )}
        {docked && result && (
          <span className="seg cypher-tabs" role="group" aria-label="Result as">
            <button type="button" aria-pressed={tab === "graph"} className={tab === "graph" ? "active" : undefined} disabled={!result.nodeIds.length}
              title={result.nodeIds.length ? `${Math.min(400, result.nodeIds.length).toLocaleString()} objects drawn in the graph` : "No objects to draw: the query returns values"}
              onClick={() => { setTab("graph"); onShow(result.nodeIds, `${text}|${result.ms}|${Date.now()}`); }}>Graph</button>
            <button type="button" aria-pressed={tab === "table"} className={tab === "table" ? "active" : undefined} onClick={() => setTab("table")}>Table</button>
          </span>
        )}
        {result && result.rows.length > 0 && <button type="button" className="btn btn-small" onClick={download}>Download CSV</button>}
        <span className="muted small" role="status" aria-live="polite">
          {running ? "Running…" : result ? `${docked && tab === "graph" ? `${Math.min(400, result.nodeIds.length).toLocaleString()} drawn below · ` : ""}${result.rows.length.toLocaleString()} row${result.rows.length === 1 ? "" : "s"}${result.truncated ? " (more not shown)" : ""} in ${result.ms.toLocaleString()} ms` : ""}
        </span>
      </div>
      {error && <p id="cypher-error" className="cypher-error" role="alert">{error.message}{where}</p>}
      {result && (!docked || tab === "table") && (result.rows.length ? (
        <div className="table-wrap cypher-results">
          <table className="data-table">
            <thead><tr>{result.columns.map((c, i) => <th key={i} scope="col">{c}</th>)}</tr></thead>
            <tbody>
              {result.rows.slice(0, MAX_SHOWN).map((r, i) => <tr key={i}>{r.map((v, j) => <td key={j}><Cell v={v} /></td>)}</tr>)}
            </tbody>
          </table>
          {result.rows.length > MAX_SHOWN && <p className="muted small">The first {MAX_SHOWN} rows are shown; the CSV has all {result.rows.length.toLocaleString()}.</p>}
        </div>
      ) : <p className="muted">No matches.</p>)}
    </section>
  );
}
