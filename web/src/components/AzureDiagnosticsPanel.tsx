import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import {
  AZURE_STATUS, azureResourceText, azureStore, checkInputs, checkSetting, hubInputs, parseDiagnosticSettings, resourceLabel, settingStatus,
  type AzureDiagnostic, type HubCheck, type HubInput, type HubStatus,
} from "../lib/azureDiagnostics";
import { entityPath, searchPath } from "../lib/routes";
import { useCatalogState } from "../lib/CatalogContext";
import { RowsFind, RowsFoot, useRowsShown } from "./RowsShown";
import type { ImportSummary } from "./ImportsOverview";

const STATUS = AZURE_STATUS;

function Status({ status, detail }: { status: HubStatus; detail?: string }) {
  const s = STATUS[status];
  return <span className={`status-label status-${s.tone}`} title={[s.fix, detail].filter(Boolean).join(" ")}>{s.label}</span>;
}

function InputLink({ i }: { i: HubInput }) {
  return (
    <span>
      <Link to={entityPath(i.id)}>{i.name}</Link>
      <span className="muted small">
        {" "}· {[i.index && `index ${i.index}`, `consumer group ${i.consumerGroup ?? "$Default"}`, i.disabled && "disabled"].filter(Boolean).join(" · ")}
      </span>
    </span>
  );
}

function HubLine({ c, children }: { c: HubCheck; children?: ReactNode }) {
  return (
    <li>
      <code>{c.hub ? `${c.namespace}/${c.hub}` : c.namespace}</code> <Status status={c.status} detail={c.status === "otherNamespace" ? `Read in: ${c.inputs.map((i) => i.namespace).join(", ")}.` : undefined} />
      {c.inputs.length > 0 && (
        <ul className="plain-list small">
          {c.inputs.map((i) => <li key={i.id}><InputLink i={i} /></li>)}
        </ul>
      )}
      {children}
    </li>
  );
}

const resourceText = azureResourceText;

/** The setting's categories: those switched on (sent) and those switched off. */
function Categories({ s, object }: { s: AzureDiagnostic; object?: string }) {
  const groups = new Set(s.logGroups ?? []);
  const name = (c: string) => (groups.has(c) ? <span key={c} title="A category group: every category in it">{c} (group)</span> : <span key={c}>{c}</span>);
  // Categories switched on are objects of their own (linked to the inputs that read them).
  const on = (c: string, kind: "log" | "metric") => (object ? <Link to={entityPath(`${object}/${kind}:${c}`)}>{name(c)}</Link> : name(c));
  const list = (cs: string[], kind?: "log" | "metric") => cs.map((c, i) => <span key={c}>{i > 0 && ", "}{kind ? on(c, kind) : name(c)}</span>);
  const off = [...s.logsOff, ...(s.metricsOff ?? [])];
  return (
    <>
      <div><span className="azure-on">On:</span> {s.logs.length || s.metrics.length ? <>{list(s.logs, "log")}{s.logs.length && s.metrics.length ? ", " : ""}{list(s.metrics, "metric")}</> : <span className="muted">none</span>}</div>
      {off.length > 0 && <div className="muted"><span className="azure-off">Off:</span> {list(off)}</div>}
    </>
  );
}

/** Import Azure diagnostic settings and check them against the add-on's Event Hub inputs. */
export function AzureDiagnosticsPanel({ entities, canImport, onSummary }: {
  entities: Entity[] | null;
  canImport: boolean;
  /** What it holds, in a line, for the overview of the imports. */
  onSummary?: (s: ImportSummary | null) => void;
}) {
  const store = useMemo(() => azureStore(), []);
  const [settings, setSettings] = useState<AzureDiagnostic[] | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const filesRef = useRef<HTMLInputElement>(null);
  // The box to paste into: open while nothing is imported (or text is in it), else behind
  // "Paste to import…" so the card stays short; files import either way.
  const [pasting, setPasting] = useState(false);
  const { showAzure } = useCatalogState();

  /** Show a list of settings, here and in the rest of the app. */
  const show = (list: AzureDiagnostic[]) => {
    setSettings(list);
    void showAzure?.(list);
  };
  const refresh = async () => {
    try {
      const list = await store.list();
      setSettings(list);
      // The rest of the app (search, object pages, graph, lineage) shows them too.
      void showAzure?.(list);
    } catch (e) {
      setError((e as Error).message);
      setSettings([]);
    }
  };
  useEffect(() => { void refresh(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const inputs = useMemo(() => (entities ? hubInputs(entities) : []), [entities]);
  // Each imported setting's object in the catalog, once the catalog shows it.
  const objects = useMemo(() => {
    const m = new Map<string, string>();
    for (const e of entities ?? []) {
      if (e.type !== "azureDiagnosticSetting") continue;
      const p = (e.properties ?? {}) as Record<string, string | undefined>;
      m.set([p.resourceType, p.resourceGroup ?? "", p.resourceName ?? "", e.name].join("|").toLowerCase(), e.id);
    }
    return m;
  }, [entities]);
  const objectOf = (s: AzureDiagnostic) => objects.get([s.resourceType, s.resourceGroup ?? "", s.resourceName, s.name].join("|").toLowerCase());
  const rows = useMemo(() => (settings ?? []).map((s) => {
    const checks = checkSetting(s, inputs);
    return { s, checks, status: settingStatus(checks) };
  }), [settings, inputs]);
  const inputRows = useMemo(() => checkInputs(inputs, settings ?? []), [inputs, settings]);
  const shownRows = useRowsShown(rows, (r) => `${r.s.name} ${r.s.resourceName} ${resourceLabel(r.s.resourceType)} ${r.s.resourceGroup ?? ""} ${r.s.eventHubNamespace ?? ""} ${r.s.eventHubName ?? ""} ${STATUS[r.status].label}`);
  const shownInputs = useRowsShown(inputRows, (r) => `${r.input.name} ${r.input.namespace}/${r.input.hub} ${r.settings.map((s) => s.name).join(" ")}`);
  const counts = rows.reduce<Record<HubStatus, number>>((n, r) => ({ ...n, [r.status]: (n[r.status] ?? 0) + 1 }), {} as Record<HubStatus, number>);
  // For the overview: how many, and how many no input reads (to fix) or to check.
  useEffect(() => {
    // Until the catalog is ready nothing can be compared with it: no figures yet.
    if (!settings || !entities) return onSummary?.(null);
    const unread = counts.unread ?? 0;
    const check = settings.length - unread - (counts.read ?? 0);
    onSummary?.(!settings.length ? { text: "none imported" } : {
      text: [`${settings.length.toLocaleString()} imported`, unread ? `${unread.toLocaleString()} no input reads` : "", check ? `${check.toLocaleString()} to check` : ""].filter(Boolean).join(" · "),
      tone: unread ? "critical" : check ? "warning" : undefined,
    });
  }, [settings, rows, entities]); // eslint-disable-line react-hooks/exhaustive-deps

  const importText = async (all: string[]) => {
    setBusy(true);
    setError(null);
    setDone(null);
    const found = all.map((t) => parseDiagnosticSettings(t));
    const read = found.flatMap((f) => f.settings);
    setProblems(found.flatMap((f) => f.problems));
    try {
      if (read.length) {
        await store.save(read);
        setText("");
        setDone(`Imported ${read.length.toLocaleString()} diagnostic setting${read.length === 1 ? "" : "s"}: ${read.slice(0, 3).map((s) => s.name).join(", ")}${read.length > 3 ? ", …" : ""}.`);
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
  const remove = async (s: AzureDiagnostic) => {
    if (!window.confirm(`Remove the imported setting ${s.name} of ${resourceText(s) || resourceLabel(s.resourceType)}? Import it again to bring it back.`)) return;
    setError(null);
    try {
      await store.remove(s._key);
      // The rest stay as read: no need to read them all again.
      show((settings ?? []).filter((x) => x._key !== s._key));
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const removeAll = async () => {
    const n = settings?.length ?? 0;
    if (!window.confirm(`Remove all ${n.toLocaleString()} imported diagnostic settings? Import them again to check them again.`)) return;
    setError(null);
    setDone(null);
    try {
      await store.removeAll();
      show([]);
      setDone(`Removed ${n.toLocaleString()} diagnostic setting${n === 1 ? "" : "s"}.`);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const showPaste = pasting || !!text.trim() || settings?.length === 0;
  return (
    <section className="card azure-diag" id="build-azure">
      <h2>Azure diagnostic settings</h2>
      <p className="muted small">
        Check that Azure sends each resource&apos;s logs to an event hub the Splunk Add-on for Microsoft Cloud Services
        reads: import the resources&apos; diagnostic settings, and each is compared with the add-on&apos;s Event Hub
        inputs in the catalog, by namespace and event hub name.
      </p>
      <details className="small">
        <summary>Where to get them, and what is kept</summary>
        <p>
          In the Azure portal, a resource&apos;s <em>Diagnostic settings</em>, <em>Edit setting</em>, then <em>JSON
          view</em>; or <code>az monitor diagnostic-settings list --resource &lt;id&gt;</code> (one resource), or the
          REST API. One setting, a list of them, or <code>{"{ \"value\": [...] }"}</code> as the CLI writes it.
        </p>
        <p>
          Kept: the resource&apos;s type, name and resource group, the setting&apos;s name, the event hub namespace and
          name, the name of the authorization rule, and the log and metric categories. Not kept: subscription ids, the
          full resource ids, and which workspace or storage account the setting also sends to (only that it does).
          A diagnostic setting has no keys; text with a key or a connection string is refused. Imported settings are
          kept in this app for everyone who uses it, not in the catalog file.
        </p>
      </details>

      {canImport && (
        <div className="azure-import">
          {showPaste && (
            <>
            <label htmlFor="azure-json">Diagnostic settings (JSON)</label>
          <textarea
            id="azure-json"
            rows={6}
            spellCheck={false}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder='{ "id": "/subscriptions/…/providers/microsoft.insights/diagnosticSettings/…", "name": "…", "properties": { "logs": […], "eventHubName": "…" } }'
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
            <button type="button" className="btn" disabled={busy} onClick={() => filesRef.current?.click()}>Import files…</button>
            <input ref={filesRef} id="azure-files" type="file" accept=".json,application/json" multiple hidden tabIndex={-1}
              onChange={(e) => { void onFiles(e.target.files); e.target.value = ""; }} />
          </div>
        </div>
      )}
      <div aria-live="polite">
        {done && <p className="small">{done}</p>}
        {problems.length > 0 && (
          <ul className="error small">{problems.map((p, i) => <li key={i}>{p}</li>)}</ul>
        )}
        {error && <p className="error small" role="alert">{error}</p>}
      </div>

      {!entities ? (
        <p className="muted small">No catalog loaded: build it to compare the settings with the add-on&apos;s inputs.</p>
      ) : !inputs.length ? (
        <p className="muted small">
          The catalog has no Event Hub inputs of the Splunk Add-on for Microsoft Cloud Services (read by the Inputs part,
          where the add-on is installed), so every imported setting shows as not read.
        </p>
      ) : null}

      {settings === null ? (
        <p className="muted small" role="status">Reading the imported settings…</p>
      ) : settings.length === 0 ? (
        <p className="muted small">No diagnostic settings imported yet.</p>
      ) : (
        <>
          <h3>Imported settings <span className="muted">({settings.length.toLocaleString()})</span></h3>
          {objects.size > 0 && (
            <p className="muted small">
              They are in the catalog too, linked to the inputs that read them:{" "}
              <Link to={searchPath({ type: "azureDiagnosticSetting" })}>search them</Link>, or open one for its relationships and lineage.
            </p>
          )}
          <p className="small">
            {(["read", "disabled", "otherNamespace", "unread", "nothingEnabled", "noEventHub"] as HubStatus[]).filter((k) => counts[k]).map((k, i) => (
              <span key={k}>{i > 0 && " · "}<Status status={k} /> {counts[k]}</span>
            ))}
          </p>
          <div className="rows-tools">
            <RowsFind r={shownRows} label="Find imported diagnostic settings" placeholder="Find by resource, setting, event hub or status" />
            {canImport && <button type="button" className="btn btn-small" onClick={() => void removeAll()} disabled={busy}>Remove all {settings.length.toLocaleString()}</button>}
          </div>
          {shownRows.shown.length > 0 && <div className="table-wrap">
            <table className="mini-table azure-table azure-settings">
              <caption className="visually-hidden">Imported diagnostic settings and the inputs that read them</caption>
              <thead>
                <tr><th scope="col">Resource</th><th scope="col">Setting</th><th scope="col">Categories</th><th scope="col">Event hub and Splunk input</th>{canImport && <th scope="col"><span className="visually-hidden">Remove</span></th>}</tr>
              </thead>
              <tbody>
                {shownRows.shown.map(({ s, checks, status }) => (
                  <tr key={s._key} className={`azure-${status}`}>
                    <td>
                      <strong>{s.resourceName || resourceLabel(s.resourceType)}</strong>
                      <div className="muted small">{s.resourceName ? resourceLabel(s.resourceType) : ""}{s.resourceGroup ? `${s.resourceName ? " · " : ""}${s.resourceGroup}` : ""}</div>
                    </td>
                    <td>
                      {objectOf(s) ? <Link to={entityPath(objectOf(s)!)}>{s.name}</Link> : s.name}
                      {s.authorizationRule && <div className="muted small">rule {s.authorizationRule}</div>}
                      {s.otherDestinations.length > 0 && <div className="muted small">also to {s.otherDestinations.join(", ")}</div>}
                    </td>
                    <td className="small">
                      <Categories s={s} object={objectOf(s)} />
                    </td>
                    <td>
                      {status === "noEventHub" ? (
                        <Status status="noEventHub" />
                      ) : (
                        <ul className="plain-list azure-hubs">
                          {checks.map((c) => <HubLine key={c.hub} c={c} />)}
                        </ul>
                      )}
                      {checks.some((c) => c.perCategory) && <div className="muted small">No event hub named: Azure sends each category to its own hub.</div>}
                      {status !== "read" && <div className="muted small">{STATUS[status].fix}</div>}
                    </td>
                    {canImport && (
                      <td><button type="button" className="link-btn small" aria-label={`Remove ${s.name} of ${s.resourceName || resourceLabel(s.resourceType)}`} onClick={() => void remove(s)}>Remove</button></td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>}
          <RowsFoot r={shownRows} noun="settings" />
        </>
      )}

      {inputRows.length > 0 && (
        <>
          <h3>Event Hub inputs <span className="muted">({inputRows.length.toLocaleString()})</span></h3>
          <div className="rows-tools">
            <RowsFind r={shownInputs} label="Find Event Hub inputs" placeholder="Find by input, namespace, event hub or setting" />
          </div>
          {shownInputs.shown.length > 0 && <div className="table-wrap">
            <table className="mini-table azure-table">
              <caption className="visually-hidden">Event Hub inputs of the Splunk Add-on for Microsoft Cloud Services and the imported settings that feed them</caption>
              <thead>
                <tr><th scope="col">Input</th><th scope="col">Namespace / event hub</th><th scope="col">Fed by imported settings</th></tr>
              </thead>
              <tbody>
                {shownInputs.shown.map(({ input, settings: feeding, sharedWith }) => (
                  <tr key={input.id}>
                    <td><InputLink i={input} /></td>
                    <td><code>{input.namespace}/{input.hub}</code></td>
                    <td className="small">
                      {feeding.length ? (
                        feeding.map((s) => <div key={s._key}>{objectOf(s) ? <Link to={entityPath(objectOf(s)!)}>{s.name}</Link> : s.name} <span className="muted">({resourceText(s) || resourceLabel(s.resourceType)}){!s.logs.length && !s.metrics.length ? " · every category off, sends nothing" : ""}</span></div>)
                      ) : (
                        <span className="muted">None imported{settings?.length ? "" : " yet"}</span>
                      )}
                      {sharedWith.length > 0 && (
                        <div className="status-label status-warning" title="Inputs that read the same event hub with the same consumer group share its events: each gets only part of them. Give each input its own consumer group.">
                          Consumer group shared with {sharedWith.map((o) => o.name).join(", ")}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>}
          <RowsFoot r={shownInputs} noun="inputs" />
        </>
      )}
    </section>
  );
}
