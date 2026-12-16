import { useEffect, useMemo, useRef, useState } from "react";
import { byLabel } from "../lib/alpha";
import type { Instance } from "../generated/catalog";
import {
  ALLOWLIST_CSV_HEADER, allowlistCsvRows, allowlistStore, entryNotes, FEATURE_BY_NAME, FEATURES, groupCounts, groupLabel, groupWarning, parseAllowlist, parseSubnet, subnetSize, type AllowlistEntry,
} from "../lib/cloudAllowlist";
import { downloadText, toCsv } from "../lib/health";
import { RowsFind, RowsFoot, useRowsShown } from "./RowsShown";
import type { ImportSummary } from "./ImportsOverview";

type Props = {
  instances: Instance[] | null;
  canImport: boolean;
  /** What it holds, in a line, for the overview of the imports. */
  onSummary?: (s: ImportSummary | null) => void;
};

const SECTION = "build-cloud-allowlist";

/** Import the subnets each Splunk Cloud stack allows, per ACS feature, enriched with what
 * the feature is for (use case, port, direction and description). */
export function CloudAllowlistPanel({ instances, canImport, onSummary }: Props) {
  const store = useMemo(() => allowlistStore(), []);
  const stacks = useMemo(() => (instances ?? []).filter((i) => i.kind === "splunkCloud"), [instances]);
  const stackName = (id?: string) => (id ? stacks.find((s) => s.id === id)?.name ?? id : "");
  const [rows, setRows] = useState<AllowlistEntry[] | null>(null);
  const [text, setText] = useState("");
  const [feature, setFeature] = useState("");
  const [stack, setStack] = useState("");
  const [only, setOnly] = useState("");
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [pasting, setPasting] = useState(false);
  const filesRef = useRef<HTMLInputElement>(null);
  // The only stack is the one an import belongs to, unless another is chosen.
  const chosenStack = stack || (stacks.length === 1 ? stacks[0].id : "");

  const refresh = async () => {
    try {
      setRows(await store.list());
    } catch (e) {
      setError((e as Error).message);
      setRows([]);
    }
  };
  useEffect(() => { void refresh(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const shownRows = useMemo(() => (rows ?? []).filter((r) => !only || r.feature === only), [rows, only]);
  const found = useRowsShown(shownRows, (r) => `${r.subnet} ${r.feature} ${FEATURE_BY_NAME.get(r.feature)?.useCase ?? ""} ${stackName(r.stack)}`);

  // Per stack and feature: how many imported, and how many ACS reported in the last build.
  const byFeature = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of rows ?? []) m.set(`${r.stack ?? ""}|${r.feature}`, (m.get(`${r.stack ?? ""}|${r.feature}`) ?? 0) + 1);
    return m;
  }, [rows]);
  const mismatches = useMemo(() => {
    const out: { stack: string; feature: string; acs: number; imported: number }[] = [];
    if (!rows?.length) return out;
    for (const s of stacks) {
      const counts = (s.properties as { ipAllowlistSubnetCounts?: Record<string, number> } | undefined)?.ipAllowlistSubnetCounts;
      if (!counts || !rows.some((r) => r.stack === s.id)) continue;
      for (const f of FEATURES) {
        const acs = counts[f.feature];
        const imported = byFeature.get(`${s.id}|${f.feature}`) ?? 0;
        if (typeof acs === "number" && acs !== imported) out.push({ stack: s.id, feature: f.feature, acs, imported });
      }
    }
    return out;
  }, [rows, stacks, byFeature]);
  // Subnets per allow list group, per stack: from the imported subnets when the stack has
  // any, else from the counts ACS gave the last build.
  const groups = useMemo(() => {
    const out: { stack: string; source: "imported" | "acs"; counts: ReturnType<typeof groupCounts> }[] = [];
    const keys = new Set((rows ?? []).map((r) => r.stack ?? ""));
    for (const key of keys) {
      const per: Record<string, number> = {};
      for (const f of FEATURES) per[f.feature] = byFeature.get(`${key}|${f.feature}`) ?? 0;
      out.push({ stack: key, source: "imported", counts: groupCounts(per) });
    }
    for (const s of stacks) {
      if (keys.has(s.id)) continue;
      const counts = (s.properties as { ipAllowlistSubnetCounts?: Record<string, number> } | undefined)?.ipAllowlistSubnetCounts;
      if (counts) out.push({ stack: s.id, source: "acs", counts: groupCounts(counts) });
    }
    return out;
  }, [rows, stacks, byFeature]);
  const groupWarnings = useMemo(() => groups.flatMap((g) => g.counts.map((c) => groupWarning(c)).filter((w): w is string => !!w).map((w) => `${stacks.length > 1 && g.stack ? `${stackName(g.stack)}, ` : ""}${w}`)), [groups]); // eslint-disable-line react-hooks/exhaustive-deps
  const flagged = useMemo(() => (rows ?? []).filter((r) => entryNotes(r.feature, parseSubnet(r.subnet)).length).length, [rows]);

  useEffect(() => {
    if (!rows) return onSummary?.(null);
    const features = new Set(rows.map((r) => r.feature)).size;
    onSummary?.({
      text: `${rows.length ? `${rows.length.toLocaleString()} subnets in ${features} feature${features === 1 ? "" : "s"}${flagged ? ` · ${flagged} to check` : ""}` : "none imported"}${groupWarnings.length ? ` · ${groupWarnings.length} group${groupWarnings.length === 1 ? "" : "s"} near or over the limit` : ""}`,
      tone: groups.some((g) => g.counts.some((c) => c.level === "over" && !c.singleInstance)) ? "critical" : flagged || mismatches.length || groupWarnings.length ? "warning" : undefined,
    });
  }, [rows, flagged, mismatches, groupWarnings, groups]); // eslint-disable-line react-hooks/exhaustive-deps

  const importText = async (all: string[]) => {
    setBusy(true);
    setError(null);
    setDone(null);
    const read = all.map((t) => parseAllowlist(t, { feature: feature || undefined, stack: chosenStack || undefined }));
    const entries = read.flatMap((r) => r.entries);
    setProblems(read.flatMap((r) => r.problems));
    try {
      if (entries.length) {
        await store.save(entries);
        setText("");
        const features = new Set(entries.map((e) => e.feature)).size;
        setDone(`Imported ${entries.length.toLocaleString()} subnet${entries.length === 1 ? "" : "s"} in ${features} feature${features === 1 ? "" : "s"}${chosenStack ? ` for ${stackName(chosenStack)}` : ""}.`);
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
  const remove = async (r: AllowlistEntry) => {
    if (!window.confirm(`Remove ${r.subnet} from the ${r.feature} allowlist here? (Splunk Cloud is not changed.)`)) return;
    setError(null);
    try {
      await store.remove(r._key);
      setRows((rows ?? []).filter((x) => x._key !== r._key));
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const removeAll = async () => {
    const n = rows?.length ?? 0;
    if (!window.confirm(`Remove all ${n.toLocaleString()} imported subnets here? (Splunk Cloud is not changed.)`)) return;
    setError(null);
    setDone(null);
    try {
      await store.removeAll();
      setRows([]);
      setDone(`Removed ${n.toLocaleString()} subnet${n === 1 ? "" : "s"}.`);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const showPaste = pasting || !!text.trim() || rows?.length === 0;
  return (
    <section className="card azure-tenants" id={SECTION}>
      <h2>Splunk Cloud IP allowlists</h2>
      <p className="muted small">
        Which subnets each Splunk Cloud stack lets in, per feature (forwarders, HEC, the search API and UI, ACS itself),
        and where federated search may connect out. A build reads only how many subnets each feature has; import the
        subnets themselves to see them here with what each feature is for.
      </p>
      <details className="small">
        <summary>What to import, and what is kept</summary>
        <p>
          The output of <code>acs ip-allowlist list</code> (JSON, every feature or one), or CSV of feature and subnet
          (a header is optional: <code>feature,subnet</code>; a column of subnets alone takes the feature chosen below).
          Features are the ACS names (<code>s2s</code>, <code>search-api</code>…) or their use case. A single address
          is kept as one-address subnet (/32 or /128).
        </p>
        <p>
          Kept: each subnet, its feature, the stack chosen and who imported it. Text with a key, secret, token or password
          is refused whole. Subnets are kept in this app for everyone who uses it, not in the catalog file. Nothing is
          changed in Splunk Cloud.
        </p>
      </details>
      <details className="small">
        <summary>The features</summary>
        <div className="table-wrap">
          <table className="mini-table">
            <caption className="visually-hidden">IP allowlist features</caption>
            <thead><tr><th scope="col">Use case</th><th scope="col">Feature</th><th scope="col">Port</th><th scope="col">Addresses</th><th scope="col">Allow list group</th><th scope="col">Description</th></tr></thead>
            <tbody>
              {FEATURES.map((f) => (
                <tr key={f.feature}><td>{f.useCase}</td><td><code>{f.feature}</code></td><td>{f.port}</td><td>{f.ip}{f.direction === "outbound" ? ", outbound" : ""}</td><td>{groupLabel(f.feature)}</td><td>{f.description}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>

      {canImport && (
        <div className="azure-import">
          <div className="actions">
            {stacks.length > 0 && (
              <label>Stack{" "}
                <select value={chosenStack} onChange={(e) => setStack(e.target.value)}>
                  {stacks.length > 1 && <option value="">(none)</option>}
                  {byLabel(stacks, (s) => s.name).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                </select>
              </label>
            )}
            <label>Feature for subnets with none{" "}
              <select value={feature} onChange={(e) => setFeature(e.target.value)}>
                <option value="">(from the text)</option>
                {FEATURES.map((f) => <option key={f.feature} value={f.feature}>{f.useCase} ({f.feature})</option>)}
              </select>
            </label>
          </div>
          {showPaste && (
            <>
              <label htmlFor={`${SECTION}-text`}>IP allowlist (ACS JSON or CSV)</label>
              <textarea id={`${SECTION}-text`} rows={4} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)}
                placeholder={"feature,subnet\ns2s,198.51.100.0/24\nhec,203.0.113.10"} />
            </>
          )}
          <div className="actions">
            {showPaste ? (
              <button type="button" className="btn btn-primary" disabled={busy || !text.trim()} onClick={() => void importText([text])}>{busy ? "Importing…" : "Import"}</button>
            ) : (
              <button type="button" className="btn" disabled={busy} onClick={() => setPasting(true)}>Paste to import…</button>
            )}
            <button type="button" className="btn" disabled={busy} onClick={() => filesRef.current?.click()}>Import files…</button>
            <input ref={filesRef} type="file" accept=".json,.csv,.txt,application/json,text/csv,text/plain" multiple hidden tabIndex={-1}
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

      {groups.length > 0 && (
        <>
          <h3 className="small">Allow list groups</h3>
          <p className="muted small">
            Each group allows at most 230 subnets across all its features&apos; allow lists together. The Single Instance
            group applies instead of Search head and Indexer on a single-instance stack.
          </p>
          {groupWarnings.length > 0 && (
            <ul className="small" role="status">{groupWarnings.map((w) => <li key={w}>⚠ {w}</li>)}</ul>
          )}
          <div className="table-wrap">
            <table className="mini-table">
              <caption className="visually-hidden">Subnets per IP allow list group</caption>
              <thead>
                <tr>{stacks.length > 1 && <th scope="col">Stack</th>}<th scope="col">Group</th><th scope="col">Features</th><th scope="col">Subnets</th><th scope="col">Limit</th><th scope="col">Status</th></tr>
              </thead>
              <tbody>
                {groups.flatMap((g) => g.counts.map((c) => (
                  <tr key={`${g.stack}|${c.group}`}>
                    {stacks.length > 1 && <td>{stackName(g.stack) || <span className="muted">none chosen</span>}</td>}
                    <td>{c.group}{c.singleInstance && <span className="muted"> (single-instance stacks)</span>}</td>
                    <td>{c.features.map((f, i) => <span key={f}>{i > 0 && ", "}<code>{f}</code></span>)}</td>
                    <td>{c.count.toLocaleString()}{g.source === "acs" && <span className="muted"> (from the last build)</span>}</td>
                    <td>{c.limit}</td>
                    <td className={c.level === "ok" ? "muted" : undefined}>{c.level === "over" ? "✖ over the limit" : c.level === "near" ? `⚠ near the limit (${c.limit - c.count} left)` : `ok (${Math.round((c.count / c.limit) * 100)}%)`}</td>
                  </tr>
                )))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {rows === null ? (
        <p className="muted small" role="status">Reading the imported allowlists…</p>
      ) : rows.length > 0 && (
        <>
          <p className="small">
            {rows.length.toLocaleString()} subnet{rows.length === 1 ? "" : "s"}:{" "}
            {FEATURES.filter((f) => rows.some((r) => r.feature === f.feature)).map((f, i) => (
              <span key={f.feature}>{i > 0 && ", "}{f.useCase} {rows.filter((r) => r.feature === f.feature).length}</span>
            ))}.
          </p>
          {mismatches.length > 0 && (
            <ul className="small">
              {mismatches.map((m) => (
                <li key={`${m.stack}|${m.feature}`}>⚠ {stackName(m.stack)}: ACS reported {m.acs} {m.feature} subnet{m.acs === 1 ? "" : "s"} in the last build; {m.imported} imported.</li>
              ))}
            </ul>
          )}
          <div className="rows-tools">
            <RowsFind r={found} label="Find imported subnets" placeholder="Find by subnet or feature" />
            <label className="small">Feature{" "}
              <select value={only} onChange={(e) => setOnly(e.target.value)}>
                <option value="">All</option>
                {byLabel(FEATURES.filter((f) => rows.some((r) => r.feature === f.feature)), (f) => f.useCase).map((f) => <option key={f.feature} value={f.feature}>{f.useCase}</option>)}
              </select>
            </label>
            <button type="button" className="btn btn-small" onClick={() => downloadText("splunk-cloud-ip-allowlists.csv", toCsv([ALLOWLIST_CSV_HEADER, ...allowlistCsvRows(shownRows)]))}>Download CSV</button>
            {canImport && <button type="button" className="btn btn-small" onClick={() => void removeAll()} disabled={busy}>Remove all {rows.length.toLocaleString()}</button>}
          </div>
          {found.shown.length > 0 && (
            <div className="table-wrap">
              <table className="mini-table azure-table">
                <caption className="visually-hidden">Imported Splunk Cloud IP allowlists</caption>
                <thead>
                  <tr>
                    {stacks.length > 1 && <th scope="col">Stack</th>}
                    <th scope="col">Use case</th><th scope="col">Feature</th><th scope="col">Group</th><th scope="col">Subnet</th><th scope="col">Port</th>
                    <th scope="col">Description</th><th scope="col">Check</th><th scope="col">Imported</th>
                    {canImport && <th scope="col"><span className="visually-hidden">Remove</span></th>}
                  </tr>
                </thead>
                <tbody>
                  {found.shown.map((r) => {
                    const f = FEATURE_BY_NAME.get(r.feature);
                    const s = parseSubnet(r.subnet);
                    const notes = entryNotes(r.feature, s);
                    return (
                      <tr key={r._key}>
                        {stacks.length > 1 && <td>{stackName(r.stack) || <span className="muted">none chosen</span>}</td>}
                        <td>{f?.useCase}</td>
                        <td><code>{r.feature}</code></td>
                        <td className="small">{groupLabel(r.feature)}</td>
                        <td><code>{r.subnet}</code>{s && <span className="muted"> · IPv{s.version}, {subnetSize(s)}</span>}</td>
                        <td>{f?.port}{f?.direction === "outbound" && <span className="muted"> (outbound)</span>}</td>
                        <td className="small">{f?.description}</td>
                        <td className={notes.length ? undefined : "muted"}>{notes.length ? `⚠ ${notes.join("; ")}` : "ok"}</td>
                        <td className="muted">{[r.by, r.at?.slice(0, 10)].filter(Boolean).join(", ")}</td>
                        {canImport && <td><button type="button" className="link-btn small" aria-label={`Remove ${r.subnet} from ${r.feature}`} onClick={() => void remove(r)}>Remove</button></td>}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <RowsFoot r={found} noun="subnets" />
        </>
      )}
    </section>
  );
}
