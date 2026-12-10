import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { changedSincePublished, parsePipelineOverview, planImport, PIPELINE_OVERVIEW, pipelineStore, type IngestPipeline } from "../lib/ingestPipelines";
import { entityPath, searchPath } from "../lib/routes";
import { useCatalogState } from "../lib/CatalogContext";
import { RowsFind, RowsFoot, useRowsShown } from "./RowsShown";
import type { ImportSummary } from "./ImportsOverview";

const RUNTIME: Record<string, string> = { INGEST: "Ingest Processor", EDGE: "Edge Processor" };

/** Import the Ingest Processor pipeline overview (JSON) into the catalog's pipelines. */
export function IngestPipelinesPanel({ entities, canImport, onSummary }: {
  entities: Entity[] | null;
  canImport: boolean;
  /** What it holds, in a line, for the overview of the imports. */
  onSummary?: (s: ImportSummary | null) => void;
}) {
  const store = useMemo(() => pipelineStore(), []);
  const [pipelines, setPipelines] = useState<IngestPipeline[] | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  // Pipelines read and being added to the catalog (seconds on a large one): the table
  // waits for the catalog, so it never says one just imported is not in it.
  const [adding, setAdding] = useState<number | null>(null);
  const filesRef = useRef<HTMLInputElement>(null);
  // The box to paste into: open while nothing is imported (or text is in it), else behind
  // "Paste to import…" so the card stays short; files import either way.
  const [pasting, setPasting] = useState(false);
  const { showPipelines } = useCatalogState();

  /** Show a list of pipelines once the rest of the app (search, object pages, graph) has them. */
  const show = async (list: IngestPipeline[]) => {
    setAdding(list.length);
    try {
      await showPipelines?.(list).catch(() => undefined);
    } finally {
      setAdding(null);
    }
    setPipelines(list);
  };
  const refresh = async () => {
    try {
      await show(await store.list());
    } catch (e) {
      setError((e as Error).message);
      setPipelines([]);
    }
  };
  useEffect(() => { void refresh(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // The catalog's pipelines, by pipeline id (lower case).
  const byId = useMemo(() => {
    const m = new Map<string, Entity>();
    for (const e of entities ?? []) {
      if (e.type !== "dmPipeline") continue;
      const id = (e.properties as { pipelineId?: unknown } | undefined)?.pipelineId;
      if (typeof id === "string") m.set(id.toLowerCase(), e);
    }
    return m;
  }, [entities]);
  const total = useMemo(() => (entities ?? []).filter((e) => e.type === "dmPipeline").length, [entities]);
  const rows = useRowsShown(pipelines ?? [], (p) => `${p.title} ${p.name ?? ""} ${p.description ?? ""} ${p.pipelineId}`);
  useEffect(() => {
    // Until the catalog is ready nothing can be compared with it: no figures yet.
    if (!pipelines || !entities) return onSummary?.(null);
    const details = pipelines.filter((p) => p.detail).length;
    onSummary?.({
      text: `${pipelines.length ? `${pipelines.length.toLocaleString()} imported${details ? ` (${details.toLocaleString()} with details)` : ""}` : "none imported"} · ${total.toLocaleString()} in the catalog`,
    });
  }, [pipelines, total, entities]); // eslint-disable-line react-hooks/exhaustive-deps

  const importText = async (all: string[]) => {
    setBusy(true);
    setError(null);
    setDone(null);
    const found = all.map((t) => parsePipelineOverview(t));
    const read = found.flatMap((f) => f.pipelines);
    const more = found.some((f) => f.more);
    setProblems([
      ...found.flatMap((f) => f.problems),
      ...(more ? ["The overview has more pages (nextLink): import each page too."] : []),
    ]);
    try {
      if (read.length) {
        const plan = planImport(read, pipelines ?? (await store.list()));
        await store.save(plan.save);
        // Details first kept on their own, now with the overview of their name.
        for (const key of plan.remove) await store.remove(key);
        setText("");
        const details = read.filter((p) => p.detailOnly).length;
        setDone(`Imported ${read.length.toLocaleString()} pipeline${read.length === 1 ? "" : "s"}${details ? ` (${details.toLocaleString()} with details)` : ""}.`);
        await refresh();
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const onFiles = async (files: FileList | null) => {
    if (!files?.length) return;
    await importText(await Promise.all([...files].map((f) => f.text())));
  };
  const remove = async (p: IngestPipeline) => {
    if (!window.confirm(`Remove the imported pipeline ${p.title}? Import it again to bring it back.`)) return;
    setError(null);
    try {
      await store.remove(p._key);
      // The rest stay as read: no need to read thousands again.
      await show((pipelines ?? []).filter((q) => q._key !== p._key));
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const removeAll = async () => {
    const n = pipelines?.length ?? 0;
    if (!window.confirm(`Remove all ${n.toLocaleString()} imported pipelines? The catalog keeps only what the build found until they are imported again.`)) return;
    setError(null);
    setDone(null);
    try {
      await store.removeAll();
      await show([]);
      setDone(`Removed ${n.toLocaleString()} pipeline${n === 1 ? "" : "s"}.`);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const showPaste = pasting || !!text.trim() || pipelines?.length === 0;
  return (
    <section className="card ingest-pipelines" id="build-ingest-pipelines">
      <h2>Ingest Processor pipelines</h2>
      <p className="muted small">
        Import the Ingest Processor pipeline overview from Splunk Cloud (JSON with <code>items</code>), and each pipeline
        shows as a Pipeline object: with its description, runtime, when it was created, changed and published, and by whom. Import
        a pipeline&apos;s details too (the JSON list of its files: <code>rootid</code>, <code>filetype</code>, <code>body</code>) for
        its SPL2, the hosts, sourcetypes and indexes it reads, where it sends, its parameters and preview data. A pipeline the build already found (by
        its id, else by its name) gets these facts added.
      </p>
      <details className="small">
        <summary>The file, and what is kept</summary>
        <p>
          The JSON list of pipelines (<code>{"{\"items\": [{\"id\", \"title\", \"name\", \"description\", \"mediaType\", \"createdAt\", \"createdBy\", \"updatedAt\", \"updatedBy\", \"publishedAt\"}], \"nextLink\"}"}</code>);
          with several pages, import each. A list of pipelines or one pipeline is read too.
        </p>
        <p>
          The details: the list of a pipeline&apos;s files (<code>{"[{\"rootname\", \"rootid\", \"id\", \"status\", \"filetype\", \"body\"}]"}</code>), with
          the SPL2 module (<code>application/vnd.splunk.search-module</code>) and its properties (<code>…search-module-properties</code>). Kept: the
          SPL2, the source rules on host, sourcetype or index (such as <code>sourcetype MATCH /^f5:.+$/</code>), the destination, the parameters, the runtime profile and
          version, the preview data&apos;s source, partition, event limit and time range, and each file&apos;s status (a file not uploaded
          yet, status 428, is shown). The hosts, sourcetypes and indexes in the catalog its rules match are linked as read by it, and the destination of
          its name as fed by it. SPL2 or a value with a key, secret or password is not kept; an email address is replaced with <code>&lt;user&gt;</code>.
          The details go with the overview pipeline of the same id (<code>rootid</code>), else the one whose title (else name) is their <code>rootname</code>, in any case or without punctuation.
          Importing the overview again keeps the details, and importing the details again keeps the overview.
          Save the whole file, every level deep: a file cut short shows <code>{"@{…}"}</code> in place of the properties (see Help).
        </p>
        <p>
          Kept: each pipeline&apos;s id, title, name, description, runtime (<code>runtime=cloud</code> is Ingest Processor),
          when it was created, changed and published, who created and last changed it (as Splunk gives them, often an
          email address), and who imported it. Its folder and your permissions are not read; an email address in a title or description is replaced with <code>&lt;user&gt;</code>,
          and a description with a key, secret or password is not kept. Pipelines are kept in this app for everyone who
          uses it, not in the catalog file; importing a pipeline again replaces it.
        </p>
      </details>

      {canImport && (
        <div className="azure-import">
          {showPaste && (
            <>
            <label htmlFor="ingest-pipelines-json">Pipeline overview or details (JSON)</label>
          <textarea
            id="ingest-pipelines-json"
            rows={4}
            spellCheck={false}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={'{"items": [{"id": "…", "title": "f5:filter:nessus_scanning", "mediaType": "application/vnd.splunk.pipeline;runtime=cloud", …}]}'}
          />
            </>
          )}
          <div className="actions">
            {showPaste ? (
              <button type="button" className="btn btn-primary" disabled={busy || !text.trim()} onClick={() => void importText([text])}>
                {busy ? "Importing…" : "Import"}
              </button>
            ) : (
              <button type="button" className="btn" disabled={busy} onClick={() => setPasting(true)}>Paste to import…</button>
            )}
            <button type="button" className="btn" disabled={busy} onClick={() => filesRef.current?.click()}>Import pipeline files…</button>
            <input ref={filesRef} id="ingest-pipelines-files" type="file" accept=".json,.txt,application/json,text/plain" multiple hidden tabIndex={-1}
              onChange={(e) => { void onFiles(e.target.files); e.target.value = ""; }} />
          </div>
        </div>
      )}
      <div aria-live="polite">
        {done && <p className="small">{done}</p>}
        {problems.length > 0 && (
          <ul className="error small">{problems.slice(0, 20).map((p, i) => <li key={i}>{p}</li>)}{problems.length > 20 && <li>…and {(problems.length - 20).toLocaleString()} more.</li>}</ul>
        )}
        {error && <p className="error small" role="alert">{error}</p>}
      </div>

      {pipelines === null ? (
        <p className="muted small" role="status">Reading the imported pipelines…</p>
      ) : (
        <>
          {adding !== null && adding !== pipelines.length && (
            <p className="muted small" role="status">Adding {adding.toLocaleString()} imported pipeline{adding === 1 ? "" : "s"} to the catalog…</p>
          )}
          <p className="small">
            {pipelines.length.toLocaleString()} pipeline{pipelines.length === 1 ? "" : "s"} imported; {total.toLocaleString()} in the catalog
            {total > 0 && <> (<Link to={searchPath({ type: "dmPipeline" })}>search the pipelines</Link>)</>}.
          </p>
          {pipelines.length > 0 && (
            <div className="rows-tools">
              <RowsFind r={rows} label="Find imported pipelines" placeholder="Find by title, description or id" />
              {canImport && <button type="button" className="btn btn-small" onClick={() => void removeAll()} disabled={busy}>Remove all {pipelines.length.toLocaleString()}</button>}
            </div>
          )}
          {pipelines.length > 0 && rows.shown.length > 0 && (
            <div className="table-wrap">
              <table className="mini-table azure-table">
                <caption className="visually-hidden">Imported Ingest Processor pipelines</caption>
                <thead>
                  <tr>
                    <th scope="col">Pipeline</th><th scope="col">Runtime</th><th scope="col">Published</th><th scope="col">Created and changed by</th><th scope="col">Details</th><th scope="col">In the catalog</th><th scope="col">Imported</th>
                    {canImport && <th scope="col"><span className="visually-hidden">Remove</span></th>}
                  </tr>
                </thead>
                <tbody>
                  {rows.shown.map((p) => {
                    const e = byId.get(p.pipelineId.toLowerCase());
                    const added = (e?.properties as { importedFrom?: unknown } | undefined)?.importedFrom === PIPELINE_OVERVIEW;
                    return (
                      <tr key={p._key}>
                        <td>{e ? <Link to={entityPath(e.id)}>{p.title}</Link> : p.title}{p.description && <div className="muted">{p.description}</div>}</td>
                        <td>{p.runtime ? RUNTIME[p.runtime] ?? p.runtime : <span className="muted">not given</span>}</td>
                        <td>
                          {p.detailOnly ? <span className="muted">overview not imported</span> : p.publishedAt ? p.publishedAt.slice(0, 10) : <span className="muted">not published</span>}
                          {changedSincePublished(p) && <div className="status-label status-warning">changed {p.updatedAt!.slice(0, 10)}, after it was published</div>}
                        </td>
                        <td>{p.createdBy || p.updatedBy ? <>{p.createdBy ?? "—"}{p.updatedBy && p.updatedBy !== p.createdBy && <div className="muted">changed by {p.updatedBy}</div>}</> : <span className="muted">not given</span>}</td>
                        <td>{p.detail ? <PipelineDetailSummary p={p} /> : <span className="muted">not imported</span>}</td>
                        <td>{!e ? <span className="muted">no</span> : added ? "added" : e.name === p.title ? "found by the build" : <>found by the build as {e.name}</>}</td>
                        <td className="muted">{[p.by, p.at?.slice(0, 10)].filter(Boolean).join(", ")}</td>
                        {canImport && <td><button type="button" className="link-btn small" aria-label={`Remove the imported pipeline ${p.title}`} onClick={() => void remove(p)}>Remove</button></td>}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <RowsFoot r={rows} noun="pipelines" />
        </>
      )}
    </section>
  );
}

function PipelineDetailSummary({ p }: { p: IngestPipeline }) {
  const d = p.detail!;
  const failed = (d.files ?? []).filter((f) => f.status !== 0 && (f.status < 200 || f.status >= 300));
  const parts = [d.spl2 && "SPL2", d.source?.length && "source", d.destination && `to ${d.destination.name}`, d.runtimeProfile && [d.runtimeProfile, d.version].filter(Boolean).join(" ")].filter(Boolean);
  return (
    <>
      {parts.join(", ") || <span className="muted">no details</span>}
      {failed.map((f) => <div key={f.file} className="status-label status-warning">{f.file}: {f.status}{f.message ? ` ${f.message}` : ""}</div>)}
    </>
  );
}
