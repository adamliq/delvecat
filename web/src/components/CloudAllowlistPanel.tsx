import { useEffect, useMemo, useRef, useState } from "react";
import { byLabel } from "../lib/alpha";
import type { Instance } from "../generated/catalog";
import {
  ALLOWLIST_CSV_HEADER, allowlistCsvRows, allowlistStore, entryNotes, FEATURE_BY_NAME, FEATURES, fromAcs, groupCounts, groupLabel, groupWarning, parseAllowlist, parseSubnet, subnetSize, type AllowlistEntry,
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

  // Imported here, and read from ACS by a build (the acsAllowlists part).
  const imported = useMemo(() => (rows ?? []).filter((r) => !fromAcs(r)), [rows]);
  const acsStacks = useMemo(() => new Set((rows ?? []).filter(fromAcs).map((r) => r.stack ?? "")), [rows]);
  // Per source, stack and feature: how many subnets.
  const byFeature = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of rows ?? []) {
      const k = `${fromAcs(r) ? "acs" : "imported"}|${r.stack ?? ""}|${r.feature}`;
      m.set(k, (m.get(k) ?? 0) + 1);
    }
    return m;
  }, [rows]);
  // What ACS answered the last build, per stack, where a feature was not read in full.
  const readProblems = useMemo(() => stacks.flatMap((s) => {
    const st = (s.properties as { ipAllowlistStatus?: Record<string, string> } | undefined)?.ipAllowlistStatus;
    return Object.entries(st ?? {}).filter(([, v]) => v !== "ok").map(([f, v]) => `${stacks.length > 1 ? `${s.name}, ` : ""}${f}: ${v} when the last build read it from ACS`);
  }), [stacks]);
  const mismatches = useMemo(() => {
    const out: { stack: string; feature: string; acs: number; imported: number }[] = [];
    if (!imported.length) return out;
    for (const s of stacks) {
      const counts = (s.properties as { ipAllowlistSubnetCounts?: Record<string, number> } | undefined)?.ipAllowlistSubnetCounts;
      if (!imported.some((r) => r.stack === s.id)) continue;
      for (const f of FEATURES) {
        // What ACS gave: the subnets a build kept, else the count it read.
        const acs = acsStacks.has(s.id) ? byFeature.get(`acs|${s.id}|${f.feature}`) ?? 0 : counts?.[f.feature];
        const mine = byFeature.get(`imported|${s.id}|${f.feature}`) ?? 0;
        if (typeof acs === "number" && acs !== mine) out.push({ stack: s.id, feature: f.feature, acs, imported: mine });
      }
    }
    return out;
  }, [imported, stacks, byFeature, acsStacks]);
  // Subnets per allow list group, per stack: from the subnets a build read from ACS when the
  // stack has them, else the imported ones, else the counts ACS gave the last build.
  const groups = useMemo(() => {
    const out: { stack: string; source: "read" | "imported" | "acs"; counts: ReturnType<typeof groupCounts> }[] = [];
    const keys = new Set((rows ?? []).map((r) => r.stack ?? ""));
    for (const key of keys) {
      const src = acsStacks.has(key) ? "acs" : "imported";
      const per: Record<string, number> = {};
      for (const f of FEATURES) per[f.feature] = byFeature.get(`${src}|${key}|${f.feature}`) ?? 0;
      out.push({ stack: key, source: src === "acs" ? "read" : "imported", counts: groupCounts(per) });
    }
    for (const s of stacks) {
      if (keys.has(s.id)) continue;
      const counts = (s.properties as { ipAllowlistSubnetCounts?: Record<string, number> } | undefined)?.ipAllowlistSubnetCounts;
      if (counts) out.push({ stack: s.id, source: "acs", counts: groupCounts(counts) });
    }
    return out;
  }, [rows, stacks, byFeature, acsStacks]);
  const groupWarnings = useMemo(() => groups.flatMap((g) => g.counts.map((c) => groupWarning(c)).filter((w): w is string => !!w).map((w) => `${stacks.length > 1 && g.stack ? `${stackName(g.stack)}, ` : ""}${w}`)), [groups]); // eslint-disable-line react-hooks/exhaustive-deps
  const flagged = useMemo(() => (rows ?? []).filter((r) => entryNotes(r.feature, parseSubnet(r.subnet)).length).length, [rows]);

  useEffect(() => {
    if (!rows) return onSummary?.(null);
    const features = new Set(rows.map((r) => r.feature)).size;
    const read = rows.length - imported.length;
    onSummary?.({
      text: `${rows.length ? `${rows.length.toLocaleString()} subnets in ${features} feature${features === 1 ? "" : "s"}${read ? ` (${read.toLocaleString()} read from ACS)` : ""}${flagged ? ` · ${flagged} to check` : ""}` : "none imported"}${groupWarnings.length ? ` · ${groupWarnings.length} group${groupWarnings.length === 1 ? "" : "s"} near or over the limit` : ""}`,
      tone: groups.some((g) => g.counts.some((c) => c.level === "over" && !c.singleInstance)) ? "critical" : flagged || mismatches.length || groupWarnings.length ? "warning" : undefined,
    });
  }, [rows, imported, flagged, mismatches, groupWarnings, groups]); // eslint-disable-line react-hooks/exhaustive-deps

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
    const n = imported.length;
    if (!window.confirm(`Remove all ${n.toLocaleString()} imported subnets here? (Those read from ACS stay; Splunk Cloud is not changed.)`)) return;
    setError(null);
    setDone(null);
    try {
      await store.removeAll();
      setRows((rows ?? []).filter(fromAcs));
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
        and where federated search may connect out. A build with the part <em>Splunk Cloud IP allow lists</em> ticked
        reads the subnets from ACS and keeps them here; or import them yourself, to see them with what each feature is for.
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
        <p>
          Read by a build: the part <em>Splunk Cloud IP allow lists</em> (off unless ticked) reads every feature&apos;s
          allow list from ACS (<code>admin.splunk.com</code>) as the person building. It needs the capabilities{" "}
          <code>acs_list_ip_allow_list</code> and <code>edit_tokens_own</code>, and this search head&apos;s address on the
          stack&apos;s <code>acs</code> allow list. It makes one token for that person&apos;s own account, valid for 5 minutes,
          and deletes it straight after; the token is never kept or shown. Each list read in full replaces the subnets read
          before; one ACS did not answer keeps them. Those subnets stay next to the imported ones and are not removed here.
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

      {readProblems.length > 0 && (
        <ul className="small" role="status">{readProblems.map((p) => <li key={p}>⚠ {p}</li>)}</ul>
      )}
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
                    <td>{c.count.toLocaleString()}<span className="muted">{g.source === "acs" ? " (counted by the last build)" : g.source === "read" ? " (read from ACS)" : " (imported)"}</span></td>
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
                <li key={`${m.stack}|${m.feature}`}>⚠ {stackName(m.stack)}: ACS gave {m.acs} {m.feature} subnet{m.acs === 1 ? "" : "s"} in the last build; {m.imported} imported.</li>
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
            {canImport && imported.length > 0 && <button type="button" className="btn btn-small" onClick={() => void removeAll()} disabled={busy}>Remove all {imported.length.toLocaleString()} imported</button>}
          </div>
          {found.shown.length > 0 && (
            <div className="table-wrap">
              <table className="mini-table azure-table">
                <caption className="visually-hidden">Splunk Cloud IP allowlists, imported and read from ACS</caption>
                <thead>
                  <tr>
                    {stacks.length > 1 && <th scope="col">Stack</th>}
                    <th scope="col">Use case</th><th scope="col">Feature</th><th scope="col">Group</th><th scope="col">Subnet</th><th scope="col">Port</th>
                    <th scope="col">Description</th><th scope="col">Check</th><th scope="col">From</th>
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
                        <td className="muted">{[fromAcs(r) ? "read from ACS" : "imported", r.by, r.at?.slice(0, 10)].filter(Boolean).join(", ")}</td>
                        {canImport && <td>{!fromAcs(r) && <button type="button" className="link-btn small" aria-label={`Remove ${r.subnet} from ${r.feature}`} onClick={() => void remove(r)}>Remove</button>}</td>}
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
