import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { parseTenantCsv, tenantIdOf, tenantStore, type AzureTenantName } from "../lib/azureTenants";
import { parseSubscriptionCsv, subscriptionIdOf, subscriptionStore, type AzureSubscriptionName } from "../lib/azureSubscriptions";
import { entityPath, searchPath } from "../lib/routes";
import { useCatalogState } from "../lib/CatalogContext";
import { RowsFind, RowsFoot, useRowsShown } from "./RowsShown";
import type { ImportSummary } from "./ImportsOverview";

/** One imported name, whatever it names. */
interface Named { _key: string; id: string; name: string; by?: string; at?: string }

/** What a names import works on: tenants or subscriptions. */
interface NamesKind {
  /** The section's id (the imports overview jumps to it) and the inputs' ids. */
  section: string;
  title: string;
  /** "tenant" or "subscription". */
  noun: string;
  type: string;
  intro: ReactNode;
  header: string;
  placeholder: string;
  /** Where the catalog's objects of this kind come from (for one no import matches). */
  from: string;
  idOf: (e: Entity) => string | undefined;
  parse: (text: string) => { rows: Named[]; problems: string[] };
  store: () => { list(): Promise<Named[]>; save(rows: Named[]): Promise<unknown>; remove(key: string): Promise<void>; removeAll(): Promise<void> };
  show: (state: ReturnType<typeof useCatalogState>) => ((rows: Named[]) => Promise<void>) | undefined;
}

const fromTenant = (n: AzureTenantName): Named => ({ _key: n._key, id: n.tenantId, name: n.name, by: n.by, at: n.at });
const fromSubscription = (n: AzureSubscriptionName): Named => ({ _key: n._key, id: n.subscriptionId, name: n.name, by: n.by, at: n.at });

const TENANTS: NamesKind = {
  section: "build-azure-tenants",
  title: "Azure tenant names",
  noun: "tenant",
  type: "azureTenant",
  intro: <>The Microsoft add-on inputs and accounts name their Azure (Entra ID) tenant by its id. Import a CSV of tenant
    id and tenant name, and each tenant shows, and is found, by its name throughout the app.</>,
  header: "tenant_id,tenant_name",
  placeholder: "tenant_id,tenant_name\n72f988bf-86f1-41af-91ab-2d7cd011db47,Contoso production",
  from: "no input or account names it",
  idOf: tenantIdOf,
  parse: (t) => { const r = parseTenantCsv(t); return { rows: r.tenants.map((x) => fromTenant(x as AzureTenantName)), problems: r.problems }; },
  store: () => {
    const s = tenantStore();
    return {
      list: async () => (await s.list()).map(fromTenant),
      save: (rows) => s.save(rows.map((r) => ({ _key: r._key, kind: "azureTenantName", tenantId: r.id, name: r.name }))),
      remove: (k) => s.remove(k),
      removeAll: () => s.removeAll(),
    };
  },
  show: (st) => st.showTenantNames && ((rows) => st.showTenantNames!(rows.map((r) => ({ _key: r._key, kind: "azureTenantName", tenantId: r.id, name: r.name, by: r.by, at: r.at ?? "" })))),
};

const SUBSCRIPTIONS: NamesKind = {
  section: "build-azure-subscriptions",
  title: "Azure subscription names",
  noun: "subscription",
  type: "azureSubscription",
  intro: <>The Microsoft add-on inputs name the Azure subscriptions they read by id. Import a CSV of subscription id and
    subscription name (the Azure portal&apos;s subscription list export reads as it is), and each subscription shows, and is
    found, by its name throughout the app.</>,
  header: "subscription_id,subscription_name",
  placeholder: "subscription_id,subscription_name\n9a8b7c6d-1111-2222-3333-444455556666,Contoso production",
  from: "no input names it",
  idOf: subscriptionIdOf,
  parse: (t) => { const r = parseSubscriptionCsv(t); return { rows: r.subscriptions.map((x) => fromSubscription(x as AzureSubscriptionName)), problems: r.problems }; },
  store: () => {
    const s = subscriptionStore();
    return {
      list: async () => (await s.list()).map(fromSubscription),
      save: (rows) => s.save(rows.map((r) => ({ _key: r._key, kind: "azureSubscriptionName", subscriptionId: r.id, name: r.name }))),
      remove: (k) => s.remove(k),
      removeAll: () => s.removeAll(),
    };
  },
  show: (st) => st.showSubscriptionNames && ((rows) => st.showSubscriptionNames!(rows.map((r) => ({ _key: r._key, kind: "azureSubscriptionName", subscriptionId: r.id, name: r.name, by: r.by, at: r.at ?? "" })))),
};

type PanelProps = {
  entities: Entity[] | null;
  canImport: boolean;
  /** What it holds, in a line, for the overview of the imports. */
  onSummary?: (s: ImportSummary | null) => void;
};

/** Import names for the Azure tenants the Microsoft add-on inputs and accounts name by id. */
export function AzureTenantsPanel(props: PanelProps) {
  return <AzureNamesPanel {...props} kind={TENANTS} />;
}

/** Import names for the Azure subscriptions the Microsoft add-on inputs name by id. */
export function AzureSubscriptionsPanel(props: PanelProps) {
  return <AzureNamesPanel {...props} kind={SUBSCRIPTIONS} />;
}

function AzureNamesPanel({ entities, canImport, onSummary, kind }: PanelProps & { kind: NamesKind }) {
  const store = useMemo(() => kind.store(), [kind]);
  const [names, setNames] = useState<Named[] | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const filesRef = useRef<HTMLInputElement>(null);
  // The box to paste into: open while nothing is imported (or text is in it), else behind
  // "Paste to import…" so the card stays short; files import either way.
  const [pasting, setPasting] = useState(false);
  const showNames = kind.show(useCatalogState());

  /** Show a list of names, here and in the rest of the app. */
  const show = (list: Named[]) => {
    setNames(list);
    // The rest of the app (search, object pages, graph) shows the names too.
    void showNames?.(list);
  };
  const refresh = async () => {
    try {
      const list = await store.list();
      setNames(list);
      // The rest of the app (search, object pages, graph) shows the names too.
      void showNames?.(list);
    } catch (e) {
      setError((e as Error).message);
      setNames([]);
    }
  };
  useEffect(() => { void refresh(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // The catalog's objects of this kind, by id.
  const tenants = useMemo(() => {
    const m = new Map<string, Entity>();
    for (const e of entities ?? []) {
      const id = kind.idOf(e);
      if (id) m.set(id, e);
    }
    return m;
  }, [entities, kind]);
  const unnamed = useMemo(() => {
    const named = new Set((names ?? []).map((n) => n.id));
    return [...tenants.keys()].filter((id) => !named.has(id)).sort();
  }, [names, tenants]);
  const rows = useRowsShown(names ?? [], (n) => `${n.name} ${n.id}`);
  useEffect(() => {
    // Until the catalog is ready nothing can be compared with it: no figures yet.
    if (!names || !entities) return onSummary?.(null);
    const named = tenants.size - unnamed.length;
    onSummary?.({
      text: `${names.length ? `${names.length.toLocaleString()} names imported` : "none imported"}${tenants.size ? ` · ${named.toLocaleString()} of ${tenants.size.toLocaleString()} ${kind.noun}s named` : ""}`,
      tone: unnamed.length && names.length ? "warning" : undefined,
    });
  }, [names, tenants, unnamed, entities]); // eslint-disable-line react-hooks/exhaustive-deps

  const importText = async (all: string[]) => {
    setBusy(true);
    setError(null);
    setDone(null);
    const found = all.map((t) => kind.parse(t));
    const read = found.flatMap((f) => f.rows);
    setProblems(found.flatMap((f) => f.problems));
    try {
      if (read.length) {
        await store.save(read);
        setText("");
        const matched = read.filter((t) => tenants.has(t.id)).length;
        setDone(`Imported ${read.length.toLocaleString()} ${kind.noun} name${read.length === 1 ? "" : "s"}; ${matched.toLocaleString()} of them name a ${kind.noun} in the catalog.`);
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
    if (!window.confirm(`Remove all ${n.toLocaleString()} imported ${kind.noun} names? The ${kind.noun}s show by their ids again until names are imported again.`)) return;
    setError(null);
    setDone(null);
    try {
      await store.removeAll();
      show([]);
      setDone(`Removed ${n.toLocaleString()} ${kind.noun} name${n === 1 ? "" : "s"}.`);
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const onFiles = async (files: FileList | null) => {
    if (!files?.length) return;
    await importText(await Promise.all([...files].map((f) => f.text())));
  };
  const remove = async (n: Named) => {
    if (!window.confirm(`Remove the name ${n.name} of ${kind.noun} ${n.id}? Import it again to bring it back.`)) return;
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
    <section className="card azure-tenants" id={kind.section}>
      <h2>{kind.title}</h2>
      <p className="muted small">{kind.intro}</p>
      <details className="small">
        <summary>The CSV, and what is kept</summary>
        <p>
          Two columns: {kind.noun} id, {kind.noun} name. A header row is optional (for example <code>{kind.header}</code>;
          the columns can be in any order and others are not read). Commas, semicolons or tabs separate the values.
        </p>
        <p>
          Kept: each {kind.noun}&apos;s id and name, and who imported it. A name with an email address in it is not imported,
          and text with a key, secret or password is refused. Names are kept in this app for everyone who uses it, not
          in the catalog file; importing a {kind.noun} again replaces its name.
        </p>
      </details>

      {canImport && (
        <div className="azure-import">
          {showPaste && (
            <>
            <label htmlFor={`${kind.section}-csv`}>{kind.noun[0].toUpperCase() + kind.noun.slice(1)} names (CSV)</label>
          <textarea
            id={`${kind.section}-csv`}
            rows={4}
            spellCheck={false}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={kind.placeholder}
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
            <input ref={filesRef} id={`${kind.section}-files`} type="file" accept=".csv,.txt,text/csv,text/plain" multiple hidden tabIndex={-1}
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
            {tenants.size.toLocaleString()} {kind.noun}{tenants.size === 1 ? "" : "s"} in the catalog, {(tenants.size - unnamed.length).toLocaleString()} named;
            {" "}{names.length.toLocaleString()} name{names.length === 1 ? "" : "s"} imported
            {tenants.size > 0 && <> (<Link to={searchPath({ type: kind.type })}>search the {kind.noun}s</Link>)</>}.
          </p>
          {unnamed.length > 0 && (
            <p className="small muted">
              No name yet: {unnamed.slice(0, 10).map((id, i) => <span key={id}>{i > 0 && ", "}<Link to={entityPath(tenants.get(id)!.id)}><code>{id}</code></Link></span>)}
              {unnamed.length > 10 && `, and ${(unnamed.length - 10).toLocaleString()} more`}.
            </p>
          )}
          {names.length > 0 && (
            <div className="rows-tools">
              <RowsFind r={rows} label={`Find imported ${kind.noun} names`} placeholder="Find by name or id" />
              {canImport && <button type="button" className="btn btn-small" onClick={() => void removeAll()} disabled={busy}>Remove all {names.length.toLocaleString()}</button>}
            </div>
          )}
          {names.length > 0 && rows.shown.length > 0 && (
            <div className="table-wrap">
              <table className="mini-table azure-table">
                <caption className="visually-hidden">Imported {kind.title}</caption>
                <thead>
                  <tr><th scope="col">Name</th><th scope="col">{kind.noun[0].toUpperCase() + kind.noun.slice(1)} id</th><th scope="col">In the catalog</th><th scope="col">Imported</th>{canImport && <th scope="col"><span className="visually-hidden">Remove</span></th>}</tr>
                </thead>
                <tbody>
                  {rows.shown.map((n) => {
                    const e = tenants.get(n.id);
                    return (
                      <tr key={n._key}>
                        <td>{e ? <Link to={entityPath(e.id)}>{n.name}</Link> : n.name}</td>
                        <td><code>{n.id}</code></td>
                        <td>{e ? "yes" : <span className="muted">no: {kind.from}</span>}</td>
                        <td className="muted">{[n.by, n.at?.slice(0, 10)].filter(Boolean).join(", ")}</td>
                        {canImport && <td><button type="button" className="link-btn small" aria-label={`Remove the name ${n.name}`} onClick={() => void remove(n)}>Remove</button></td>}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <RowsFoot r={rows} noun={`${kind.noun} names`} />
        </>
      )}
    </section>
  );
}
