import { onTabKeys } from "../lib/tabKeys";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { SqlEditor, type SqlEditorHandle } from "../components/SqlEditor";
import { SqlResults } from "../components/SqlResults";
import { useCatalog } from "../lib/CatalogContext";
import { EXAMPLES, VIEWS, type QueryResult, type Table } from "../lib/sql";
import { catalogDb, keepSaved, savedSize, Stopped, type CatalogDb, type LoadProgress } from "../lib/sqlDb";
import { explainError, formatSql, jsonPaths, type ErrorHelp } from "../lib/sqlEditor";
import { replaceName } from "../lib/sqlFix";
import { EXAMPLE_GROUPS, exampleInfo } from "../lib/sqlExamples";
import { latest } from "../lib/latest";
import * as store from "../lib/sqlStore";
import { sharedQueries, type SharedQuery } from "../lib/sharedQueries";
import { useHistoryParams } from "../lib/urlState";
import "./SqlPage.css";

type DbState = { status: "loading" } | { status: "error"; message: string } | ({ status: "ready" } & CatalogDb);
type Side = "examples" | "tables" | "history" | "saved";

const when = (iso: string) => new Date(iso).toLocaleString();

export default function SqlPage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useHistoryParams();
  const [sql, setSql] = useState(params.get("q") ?? EXAMPLES[0].sql);
  const [db, setDb] = useState<DbState>({ status: "loading" });
  const [result, setResult] = useState<QueryResult | null>(null);
  // One per result shown: a new result starts the results' sort and filter afresh.
  const [resultNo, setResultNo] = useState(0);
  const [error, setError] = useState<ErrorHelp | null>(null);
  const [hints, setHints] = useState<string[]>([]);
  const [side, setSide] = useState<Side>("examples");
  const [exampleFilter, setExampleFilter] = useState("");
  const [history, setHistory] = useState(store.history);
  const [savedQueries, setSaved] = useState(store.saved);
  const [copied, setCopied] = useState(false);
  const copiedTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(copiedTimer.current), []);
  const shared = useMemo(() => sharedQueries(), []);
  const [sharedList, setSharedList] = useState<SharedQuery[] | null>(null);
  const [canShare, setCanShare] = useState(false);
  const [shareNote, setShareNote] = useState<string | null>(null);
  useEffect(() => {
    if (!shared || side !== "saved") return;
    let live = true;
    shared.list().then((l) => live && setSharedList(l)).catch((e) => live && (setSharedList([]), setShareNote(String(e instanceof Error ? e.message : e))));
    shared.canWrite().then((w) => live && setCanShare(w)).catch(() => undefined);
    return () => { live = false; };
  }, [shared, side]);
  const share = async (name: string, text: string) => {
    if (!shared) return;
    try {
      const q = await shared.share(name, text);
      setSharedList((l) => [...(l ?? []).filter((x) => x._key !== q._key), q].sort((a, b) => a.name.localeCompare(b.name)));
      setShareNote(`Shared "${q.name}" with everyone in the app.`);
    } catch (e) {
      setShareNote(e instanceof Error ? e.message : String(e));
    }
  };
  const unshare = async (key: string) => {
    if (!shared) return;
    try {
      await shared.remove(key);
      setSharedList((l) => (l ?? []).filter((x) => x._key !== key));
      setShareNote("Removed.");
    } catch (e) {
      setShareNote(e instanceof Error ? e.message : String(e));
    }
  };
  const [filling, setFilling] = useState<LoadProgress | null>(null);
  const [background, setBackground] = useState<LoadProgress | null>(null);
  const [running, setRunning] = useState(false);
  const [savedBytes, setSavedBytes] = useState<number | undefined>();
  const [storageNote, setStorageNote] = useState<string | null>(null);
  const [, setStorageTick] = useState(0);
  const refreshSize = useCallback(() => { void savedSize().then(setSavedBytes); }, []);
  useEffect(() => { if (!background && !filling) refreshSize(); }, [background, filling, db.status, refreshSize]);
  const clearSaved = async (keep: boolean) => {
    if (db.status !== "ready") return;
    const turningOn = keep && !keepSaved();
    setStorageNote(turningOn ? "Keeping tables in this browser again…" : keep ? "Clearing the saved tables…" : "Clearing the saved tables and keeping them for this visit only from now on…");
    const ok = await db.clearSaved(keep);
    setStorageNote(!ok ? "Could not clear them: the console is open in another tab. Close it and try again."
      : turningOn ? "Tables will be kept in this browser again."
      : keep ? "Saved tables cleared." : "Saved tables cleared; tables will be kept for each visit only.");
    setStorageTick((n) => n + 1);
    refreshSize();
  };
  const editor = useRef<SqlEditorHandle>(null);
  const lastRun = useRef<string | null>(null);
  // Runs can overlap (Ctrl+Enter or an example while a table fills for the last one): only
  // the one started last shows its result, and the others' are dropped.
  const [startRun] = useState(() => latest());

  useEffect(() => {
    let cancelled = false;
    startRun(); // a run on the catalog before (the scope switched) shows nothing now
    setRunning(false);
    // Its result, hints and error were the other catalog's: the query in the link runs again
    // on this one once it is ready.
    setResult(null);
    setHints([]);
    setError(null);
    lastRun.current = null;
    setFilling(null);
    setDb({ status: "loading" });
    catalogDb(catalog)
      .then((d) => {
        if (cancelled) return;
        setDb({ status: "ready", ...d });
        void d.prefetch((p) => !cancelled && setBackground(p)).finally(() => !cancelled && setBackground(null));
      })
      .catch((e: unknown) => !cancelled && setDb({ status: "error", message: String(e) }));
    return () => {
      cancelled = true; // the database stays cached for the next visit
    };
  }, [catalog, startRun]);

  // Tables and views, for completion and highlighting in the editor.
  const tables = useMemo<Table[]>(
    () => (db.status === "ready" ? [...db.tables, ...VIEWS.map((v) => ({ name: v.name, doc: v.doc, columns: v.columns, rows: [], built: true }))] : []),
    [db],
  );

  const run = useCallback(async (text: string) => {
    // Nothing to run (Ctrl+Enter in an empty editor): keep the last result and the address.
    if (db.status !== "ready" || !text.trim()) return;
    const current = startRun();
    lastRun.current = text;
    // Replaced: the editor holds the query, so back would not bring an older one into it.
    setParams((p) => { const next = new URLSearchParams(p); next.set("q", text); return next; }, { replace: true });
    setRunning(true); // filling the tables is part of the run
    setFilling(null);
    try {
      // Fill the tables this query uses on first use, and entities when the query reads JSON
      // paths (for the hints below): a first query on relationships alone does not wait for them.
      await db.ensure(jsonPaths(text).length ? `${text} entities` : text, (p) => current() && setFilling(p));
    } catch (e) {
      if (!current()) return;
      setFilling(null);
      setRunning(false);
      setError({ message: e instanceof Stopped ? "Stopped." : `Could not load the catalog into SQLite: ${e instanceof Error ? e.message : String(e)}` });
      return;
    }
    if (!current()) return;
    setFilling(null);
    try {
      const r = await db.query(text);
      if (!current()) return;
      setResult(r);
      setResultNo((n) => n + 1);
      setError(null);
      setHistory(store.remember(text, r.rows.length));
      // JSON paths the query reads from settings that no object has: likely a typo. One
      // object having it is enough, so the check stops at the first.
      const missing: string[] = [];
      for (const path of jsonPaths(text)) {
        try {
          const n = await db.query(`SELECT 1 FROM entities WHERE json_extract(settings, '${path.replace(/'/g, "''")}') IS NOT NULL LIMIT 1`);
          if (!n.rows.length) missing.push(path);
        } catch {
          /* not a valid path: the query's own error says so */
        }
      }
      if (!current()) return;
      setHints(missing.map((path) => `No object's settings contain ${path}: check the key (an object's Raw tab shows its properties).`));
    } catch (e) {
      if (!current()) return;
      setResult(null);
      setHints([]);
      setError(e instanceof Stopped ? { message: "Stopped." } : explainError(e instanceof Error ? e.message : String(e), text, db.tables));
    } finally {
      if (current()) setRunning(false);
    }
  }, [db, setParams, startRun]);

  // Run the query in the link (shared links, back / forward) once the database is ready.
  const linked = params.get("q");
  useEffect(() => {
    if (db.status === "ready" && linked && linked !== lastRun.current) {
      setSql(linked);
      run(linked);
    }
  }, [db, linked, run]);

  const load = (text: string) => { setSql(text); run(text); };
  const copyLink = async () => {
    const url = new URL(window.location.href);
    try {
      await navigator.clipboard.writeText(url.toString());
      setCopied(true);
      clearTimeout(copiedTimer.current);
      copiedTimer.current = setTimeout(() => setCopied(false), 2000);
    } catch {
      window.prompt("Copy this link", url.toString());
    }
  };
  const saveQuery = () => {
    const name = window.prompt("Save this query as", savedQueries.find((s) => s.sql === sql.trim())?.name ?? "");
    if (name) { setSaved(store.save(name, sql)); setSide("saved"); }
  };
  const fixError = (suggestion: string) => {
    const m = /no such (?:column|table|function): ([\w.]+)/i.exec(error?.message ?? "");
    if (!m) return;
    const name = m[1].split(".").pop()!;
    const fixed = replaceName(sql, name, suggestion, error?.line, error?.column);
    setSql(fixed);
    run(fixed);
  };

  const examples = useMemo(() => {
    const f = exampleFilter.trim().toLowerCase();
    const items = EXAMPLES.map((x) => ({ ...x, ...exampleInfo(x.title) }))
      .filter((x) => !f || `${x.title} ${x.description} ${x.group}`.toLowerCase().includes(f));
    return EXAMPLE_GROUPS.map((g) => [g, items.filter((x) => x.group === g)] as const).filter(([, xs]) => xs.length);
  }, [exampleFilter]);

  return (
    <div className="stack">
      <div>
        <h1>SQL console</h1>
        <p className="lede">Query the catalog with SQLite. It runs in your browser on the loaded catalog and cannot change anything.</p>
      </div>

      <div className="sql-layout">
        <div className="sql-main">
          <SqlEditor ref={editor} value={sql} onChange={setSql} onRun={() => run(sql)} tables={tables} errorLine={error?.line} />
          <div className="sql-actions">
            <button className="btn btn-primary" onClick={() => run(sql)} disabled={db.status !== "ready" || running || !sql.trim()}>Run</button>
            {(running || filling) && db.status === "ready" && (
              <button className="btn" onClick={() => { setFilling(null); void db.stop(); }} title="Stop the query; tables already loaded stay">Stop</button>
            )}
            <button className="btn" onClick={() => setSql(formatSql(sql))}>Format</button>
            <button className="btn" onClick={saveQuery} disabled={!sql.trim()}>Save…</button>
            <button className="btn" onClick={() => void copyLink()}>{copied ? "Link copied" : "Copy link"}</button>
            {/* Kept in the page, so screen readers announce the change. */}
            <span className="visually-hidden" role="status">{copied ? "Link copied" : ""}</span>
            <span className="muted small">Ctrl+Enter to run · Tab to complete</span>
          </div>

          {db.status === "loading" && <p className="muted">Loading SQLite…</p>}
          {running && !filling && <p className="muted" role="status">Running…</p>}
          {filling && (
            <p className="muted" role="status">
              Loading table <code>{filling.table}</code>
              {filling.rows ? <> ({filling.rows.toLocaleString()} rows)</> : null}: {Math.round(filling.done * 100)}%
              {" "}· each table is loaded the first time a query uses it
            </p>
          )}
          {!filling && background && (
            <p className="muted small" role="status">
              Loading table <code>{background.table}</code> in the background: {Math.round(background.done * 100)}%
            </p>
          )}
          {db.status === "error" && (
            <p className="error">
              Could not start SQLite: {db.message}
              {/Content Security|unsafe-eval|wasm-unsafe-eval/i.test(db.message) && (
                <><br />This site&apos;s Content-Security-Policy blocks WebAssembly. The SQL console needs <code>&apos;wasm-unsafe-eval&apos;</code> in <code>script-src</code> (the rest of the app does not); see Help, &quot;Running under a Content-Security-Policy&quot;.</>
              )}
            </p>
          )}
          {db.status === "ready" && (() => {
            const st = db.storage();
            const mb = savedBytes ? ` (${savedBytes >= 1e9 ? `${(savedBytes / 1e9).toFixed(1)} GB` : `${Math.max(1, Math.round(savedBytes / 1e6))} MB`} in this browser)` : "";
            return (
              <div className="muted small sql-storage">
                <p className="muted small">
                  {st.saved
                    ? st.reopened
                      ? `Tables kept in this browser from your last visit${mb}: they open at once until a new catalog is published.`
                      : `Tables are kept in this browser once filled${mb}, so your next visit opens them at once.`
                    : `Tables are filled for this visit only: ${st.memoryReason ?? "the browser's storage is not available"}.`}
                </p>
                <label>
                  <input type="checkbox" checked={keepSaved()} onChange={(e) => void clearSaved(e.target.checked)} disabled={running || !!filling} />{" "}
                  Keep tables in this browser
                </label>
                {(st.saved || !!savedBytes) && (
                  <> {" · "}<button type="button" className="link-btn" onClick={() => void clearSaved(true)} disabled={running || !!filling}>Clear saved tables</button></>
                )}
                {storageNote && <span role="status"> · {storageNote}</span>}
              </div>
            );
          })()}
          {error && (
            <div className="error sql-error" role="alert">
              <div>{error.message}{error.line ? <span className="muted small"> · line {error.line}, column {error.column}</span> : null}</div>
              {error.suggestion && (
                <div>
                  Did you mean <code>{error.suggestion}</code>?{" "}
                  <button type="button" className="btn btn-small" onClick={() => fixError(error.suggestion!)}>Use {error.suggestion}</button>
                </div>
              )}
            </div>
          )}
          {hints.map((h) => <p key={h} className="notice small">{h}</p>)}
          {result && <SqlResults key={resultNo} result={result} ids={catalog.byId} downloadAll={db.status === "ready" && lastRun.current ? () => db.csv(lastRun.current!) : undefined} />}
        </div>

        <aside className="sql-schema" aria-label="Examples, tables, history and saved queries">
          <div className="seg sql-side-tabs" role="tablist" aria-label="Side panel" onKeyDown={onTabKeys}>
            {(["examples", "tables", "history", "saved"] as Side[]).map((s) => (
              <button key={s} id={`sql-side-tab-${s}`} type="button" role="tab" aria-selected={side === s} aria-controls="sql-side-panel" tabIndex={side === s ? 0 : -1} className={side === s ? "active" : undefined} onClick={() => setSide(s)}>
                {s === "examples" ? "Examples" : s === "tables" ? "Tables" : s === "history" ? "History" : `Saved${savedQueries.length ? ` (${savedQueries.length})` : ""}`}
              </button>
            ))}
          </div>

          <div id="sql-side-panel" role="tabpanel" aria-labelledby={`sql-side-tab-${side}`}>
          {side === "examples" && (
            <div className="sql-examples-list">
              <input type="search" placeholder="Search examples" aria-label="Search examples" value={exampleFilter} onChange={(e) => setExampleFilter(e.target.value)} />
              {examples.map(([group, xs]) => (
                <div key={group}>
                  <div className="facet-group-title">{group}</div>
                  <ul className="plain-list">
                    {xs.map((x) => (
                      <li key={x.title}>
                        <button type="button" className="link-btn sql-example" onClick={() => load(x.sql)}>{x.title}</button>
                        {x.description && <div className="muted small">{x.description}</div>}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
              {/* Announced as the list narrows while typing. */}
              <p className="muted small" role="status">{exampleFilter.trim() ? (() => { const n = examples.reduce((t, [, xs]) => t + xs.length, 0); return n ? `${n} example${n === 1 ? "" : "s"}` : "No example matches."; })() : ""}</p>
            </div>
          )}

          {side === "tables" && db.status === "ready" && db.tables.map((t) => (
            <details key={t.name}>
              <summary>
                <code>{t.name}</code> <span className="muted small">{db.counts.get(t.name)?.toLocaleString() ?? (t.built ? t.rows.length.toLocaleString() : t.count !== undefined ? t.count.toLocaleString() : "loads when used")}</span>
              </summary>
              <p className="small">{t.doc}</p>
              <ul className="plain-list small">
                <li><button type="button" className="link-btn" onClick={() => editor.current?.insert(t.name)} title="Insert at the cursor"><code>{t.name}</code></button> <span className="muted">insert the table name</span></li>
                {t.columns.map((c) => (
                  <li key={c.name}>
                    <button type="button" className="link-btn" onClick={() => editor.current?.insert(c.name)} title="Insert at the cursor"><code>{c.name}</code></button>{" "}
                    <span className="muted">{c.type.toLowerCase()}{c.doc ? ` · ${c.doc}` : ""}</span>
                  </li>
                ))}
              </ul>
              <button className="btn btn-small" onClick={() => load(`SELECT * FROM ${t.name} LIMIT 100;`)}>Preview</button>
            </details>
          ))}

          {side === "tables" && db.status === "ready" && VIEWS.map((v) => (
            <details key={v.name}>
              <summary><code>{v.name}</code> <span className="muted small">view</span></summary>
              <p className="small">{v.doc}</p>
              <ul className="plain-list small">
                {v.columns.map((c) => (
                  <li key={c.name}>
                    <button type="button" className="link-btn" onClick={() => editor.current?.insert(c.name)} title="Insert at the cursor"><code>{c.name}</code></button>{" "}
                    <span className="muted">{c.type.toLowerCase()}{c.doc ? ` · ${c.doc}` : ""}</span>
                  </li>
                ))}
              </ul>
              <button className="btn btn-small" onClick={() => load(`SELECT * FROM ${v.name} LIMIT 100;`)}>Preview</button>
            </details>
          ))}

          {side === "history" && (
            <div>
              {history.length === 0 ? <p className="muted small">Queries you run appear here (in this browser only).</p> : (
                <>
                  <ul className="plain-list sql-history">
                    {history.map((h) => (
                      <li key={h.sql}>
                        <button type="button" className="link-btn" onClick={() => load(h.sql)} title={h.sql}><code>{h.sql.replace(/\s+/g, " ").slice(0, 90)}</code></button>
                        <div className="muted small">{when(h.at)}{h.rows !== undefined ? ` · ${h.rows.toLocaleString()} row${h.rows === 1 ? "" : "s"}` : ""}</div>
                      </li>
                    ))}
                  </ul>
                  <button type="button" className="btn btn-small" onClick={() => { store.clearHistory(); setHistory([]); }}>Clear history</button>
                </>
              )}
            </div>
          )}

          {side === "saved" && (
            <div>
              {shared && (
                <>
                  <div className="facet-group-title">Shared with everyone in the app</div>
                  {sharedList === null ? <p className="muted small">Loading…</p> : sharedList.length === 0 ? (
                    <p className="muted small">{canShare ? "None yet: Share a query saved below." : "None yet. Catalog publishers can share queries here."}</p>
                  ) : (
                    <ul className="plain-list sql-history">
                      {sharedList.map((q) => (
                        <li key={q._key}>
                          <button type="button" className="link-btn" onClick={() => load(q.sql)} title={q.sql}>{q.name}</button>{" "}
                          {canShare && <button type="button" className="link-btn muted small" onClick={() => void unshare(q._key)} aria-label={`Remove shared query ${q.name}`}>remove</button>}
                          <div className="muted small">{q.by ? `${q.by} · ` : ""}{when(q.at)}</div>
                        </li>
                      ))}
                    </ul>
                  )}
                  {shareNote && <p className="small" role="status">{shareNote}</p>}
                  <div className="facet-group-title">In this browser</div>
                </>
              )}
              {savedQueries.length === 0 ? <p className="muted small">Save a query with <em>Save…</em>; saved queries stay in this browser.</p> : (
                <ul className="plain-list sql-history">
                  {savedQueries.map((s) => (
                    <li key={s.name}>
                      <button type="button" className="link-btn" onClick={() => load(s.sql)} title={s.sql}>{s.name}</button>{" "}
                      {shared && canShare && <button type="button" className="link-btn small" onClick={() => void share(s.name, s.sql)} aria-label={`Share saved query ${s.name}`}>share</button>}{" "}
                      <button type="button" className="link-btn muted small" onClick={() => setSaved(store.unsave(s.name))} aria-label={`Delete saved query ${s.name}`}>delete</button>
                      <div className="muted small"><code>{s.sql.replace(/\s+/g, " ").slice(0, 70)}</code></div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
          </div>
        </aside>
      </div>
    </div>
  );
}
