import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { parseTenantCsv, tenantIdOf, tenantStore, type AzureTenantName } from "../lib/azureTenants";
import { entityPath, searchPath } from "../lib/routes";
import { useCatalogState } from "../lib/CatalogContext";
import { RowsFind, RowsFoot, useRowsShown } from "./RowsShown";
import type { ImportSummary } from "./ImportsOverview";

/** Import names for the Azure tenants the Microsoft add-on inputs and accounts name by id. */
export function AzureTenantsPanel({ entities, canImport, onSummary }: {
  entities: Entity[] | null;
  canImport: boolean;
  /** What it holds, in a line, for the overview of the imports. */
  onSummary?: (s: ImportSummary | null) => void;
}) {
  const store = useMemo(() => tenantStore(), []);
  const [names, setNames] = useState<AzureTenantName[] | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const filesRef = useRef<HTMLInputElement>(null);
  // The box to paste into: open while nothing is imported (or text is in it), else behind
  // "Paste to import…" so the card stays short; files import either way.
  const [pasting, setPasting] = useState(false);
  const { showTenantNames } = useCatalogState();

  /** Show a list of names, here and in the rest of the app. */
  const show = (list: AzureTenantName[]) => {
    setNames(list);
    // The rest of the app (search, object pages, graph) shows the names too.
    void showTenantNames?.(list);
  };
  const refresh = async () => {
    try {
      const list = await store.list();
      setNames(list);
      // The rest of the app (search, object pages, graph) shows the names too.
      void showTenantNames?.(list);
    } catch (e) {
      setError((e as Error).message);
      setNames([]);
    }
  };
  useEffect(() => { void refresh(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // The catalog's tenants, by id.
  const tenants = useMemo(() => {
    const m = new Map<string, Entity>();
    for (const e of entities ?? []) {
      const id = tenantIdOf(e);
      if (id) m.set(id, e);
    }
    return m;
  }, [entities]);
  const unnamed = useMemo(() => {
    const named = new Set((names ?? []).map((n) => n.tenantId));
    return [...tenants.keys()].filter((id) => !named.has(id)).sort();
  }, [names, tenants]);
  const rows = useRowsShown(names ?? [], (n) => `${n.name} ${n.tenantId}`);
  useEffect(() => {
    // Until the catalog is ready nothing can be compared with it: no figures yet.
    if (!names || !entities) return onSummary?.(null);
    const named = tenants.size - unnamed.length;
    onSummary?.({
      text: `${names.length ? `${names.length.toLocaleString()} names imported` : "none imported"}${tenants.size ? ` · ${named.toLocaleString()} of ${tenants.size.toLocaleString()} tenants named` : ""}`,
      tone: unnamed.length && names.length ? "warning" : undefined,
    });
  }, [names, tenants, unnamed, entities]); // eslint-disable-line react-hooks/exhaustive-deps

  const importText = async (all: string[]) => {
    setBusy(true);
    setError(null);
    setDone(null);
    const found = all.map((t) => parseTenantCsv(t));
    const read = found.flatMap((f) => f.tenants);
    setProblems(found.flatMap((f) => f.problems));
    try {
      if (read.length) {
        await store.save(read);
        setText("");
        const matched = read.filter((t) => tenants.has(t.tenantId)).length;
        setDone(`Imported ${read.length.toLocaleString()} tenant name${read.length === 1 ? "" : "s"}; ${matched.toLocaleString()} of them name a tenant in the catalog.`);
        await refresh();
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const removeAll = async () => {
    const n = names?.length ?? 0;
    if (!window.confirm(`Remove all ${n.toLocaleString()} imported tenant names? The tenants show by their ids again until names are imported again.`)) return;
    setError(null);
    setDone(null);
    try {
      await store.removeAll();
      show([]);
      setDone(`Removed ${n.toLocaleString()} tenant name${n === 1 ? "" : "s"}.`);
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const onFiles = async (files: FileList | null) => {
    if (!files?.length) return;
    await importText(await Promise.all([...files].map((f) => f.text())));
  };
  const remove = async (n: AzureTenantName) => {
    if (!window.confirm(`Remove the name ${n.name} of tenant ${n.tenantId}? Import it again to bring it back.`)) return;
    setError(null);
    try {
      await store.remove(n._key);
      // The rest stay as read: no need to read thousands again.
      show((names ?? []).filter((m) => m._key !== n._key));
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const showPaste = pasting || !!text.trim() || names?.length === 0;
  return (
    <section className="card azure-tenants" id="build-azure-tenants">
      <h2>Azure tenant names</h2>
      <p className="muted small">
        The Microsoft add-on inputs and accounts name their Azure (Entra ID) tenant by its id. Import a CSV of tenant
        id and tenant name, and each tenant shows, and is found, by its name throughout the app.
      </p>
      <details className="small">
        <summary>The CSV, and what is kept</summary>
        <p>
          Two columns: tenant id, tenant name. A header row is optional (for example <code>tenant_id,tenant_name</code>;
          the columns can be in any order and others are not read). Commas, semicolons or tabs separate the values.
        </p>
        <p>
          Kept: each tenant&apos;s id and name, and who imported it. A name with an email address in it is not imported,
          and text with a key, secret or password is refused. Names are kept in this app for everyone who uses it, not
          in the catalog file; importing a tenant again replaces its name.
        </p>
      </details>

      {canImport && (
        <div className="azure-import">
          {showPaste && (
            <>
            <label htmlFor="azure-tenants-csv">Tenant names (CSV)</label>
          <textarea
            id="azure-tenants-csv"
            rows={4}
            spellCheck={false}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={"tenant_id,tenant_name\n72f988bf-86f1-41af-91ab-2d7cd011db47,Contoso production"}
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
            <button type="button" className="btn" disabled={busy} onClick={() => filesRef.current?.click()}>Import CSV files…</button>
            <input ref={filesRef} id="azure-tenants-files" type="file" accept=".csv,.txt,text/csv,text/plain" multiple hidden tabIndex={-1}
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

      {names === null ? (
        <p className="muted small" role="status">Reading the imported names…</p>
      ) : (
        <>
          <p className="small">
            {tenants.size.toLocaleString()} tenant{tenants.size === 1 ? "" : "s"} in the catalog, {(tenants.size - unnamed.length).toLocaleString()} named;
            {" "}{names.length.toLocaleString()} name{names.length === 1 ? "" : "s"} imported
            {tenants.size > 0 && <> (<Link to={searchPath({ type: "azureTenant" })}>search the tenants</Link>)</>}.
          </p>
          {unnamed.length > 0 && (
            <p className="small muted">
              No name yet: {unnamed.slice(0, 10).map((id, i) => <span key={id}>{i > 0 && ", "}<Link to={entityPath(tenants.get(id)!.id)}><code>{id}</code></Link></span>)}
              {unnamed.length > 10 && `, and ${(unnamed.length - 10).toLocaleString()} more`}.
            </p>
          )}
          {names.length > 0 && (
            <div className="rows-tools">
              <RowsFind r={rows} label="Find imported tenant names" placeholder="Find by name or id" />
              {canImport && <button type="button" className="btn btn-small" onClick={() => void removeAll()} disabled={busy}>Remove all {names.length.toLocaleString()}</button>}
            </div>
          )}
          {names.length > 0 && rows.shown.length > 0 && (
            <div className="table-wrap">
              <table className="mini-table azure-table">
                <caption className="visually-hidden">Imported Azure tenant names</caption>
                <thead>
                  <tr><th scope="col">Tenant name</th><th scope="col">Tenant id</th><th scope="col">In the catalog</th><th scope="col">Imported</th>{canImport && <th scope="col"><span className="visually-hidden">Remove</span></th>}</tr>
                </thead>
                <tbody>
                  {rows.shown.map((n) => {
                    const e = tenants.get(n.tenantId);
                    return (
                      <tr key={n._key}>
                        <td>{e ? <Link to={entityPath(e.id)}>{n.name}</Link> : n.name}</td>
                        <td><code>{n.tenantId}</code></td>
                        <td>{e ? "yes" : <span className="muted">no: no input or account names it</span>}</td>
                        <td className="muted">{[n.by, n.at?.slice(0, 10)].filter(Boolean).join(", ")}</td>
                        {canImport && <td><button type="button" className="link-btn small" aria-label={`Remove the name ${n.name}`} onClick={() => void remove(n)}>Remove</button></td>}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <RowsFoot r={rows} noun="tenant names" />
        </>
      )}
    </section>
  );
}
