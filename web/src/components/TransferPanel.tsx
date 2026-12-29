import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { CatalogBundle } from "../generated/catalog";
import {
  bytesToBase64, DEFAULT_EXCHANGE_INDEX, emptyIndexText, exportCatalog, importAgeDays, importCatalog, followIndex, FOLLOW_MS, importedFromOtherHost, isIndexName, leftOutOf, leftOutWords, lookInIndex, newOffers, offerState,
  ignoreStack, removeImported, scheduledImportHosts, scheduledImportIndex, scheduledImportNew, setStaleImportDays, staleBadge, staleImportDays, unignoreStack, type DeclinedStack, type ImportMode, type ImportSummary, type IndexOffer, type OfferState,
} from "../lib/transfer";
import { IMPORT_SCHEDULE_NAME, readSchedule } from "../lib/schedule";
import { importOptions } from "../lib/importSchedule";
import { readBuildStatus } from "../lib/splunkBuild";
import { ImportProgress } from "./ImportProgress";
import { ExchangeAccess } from "./ExchangeAccess";
import { readAppVersion, VERSION_GAP, versionGap, versionWords } from "../lib/sending";

const STATE_WORDS: Record<OfferState, string> = {
  own: "Sent from this stack",
  current: "Imported (this copy)",
  resent: "The copy imported, sent again by another host",
  unchanged: "The same catalog as the one imported, sent again (nothing changed there)",
  newer: "Newer than the copy imported",
  older: "Older than the copy imported",
  new: "Not imported yet",
  declined: "Not imported: removed or ignored here",
  incomplete: "Still arriving",
  unreadable: "From a newer Licoryx Delvecat: upgrade the app here to import it",
  tooLarge: "Too large to read here: not imported",
};
/** One copy in the index: a generation sent by a host. */
const offerKey = (o: IndexOffer) => `${o.generation}|${o.host}`;
const when = (iso?: string) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—");
const mb = (n?: number) => (n === undefined ? "—" : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1e3))} KB`);

/** Export this stack's catalog, or import another stack's (a file, or read directly). */
export function TransferPanel({ bundle, canImport, inSplunk, onImported, defaultIndex }: {
  bundle: CatalogBundle | null;
  canImport: boolean;
  inSplunk: boolean;
  onImported: () => void;
  /** The index to look in until one is typed: the one the scheduled import or builds use. */
  defaultIndex?: string;
}) {
  const [from, setFrom] = useState<"stack" | "file" | "index">("stack");
  const [index, setIndex] = useState(defaultIndex || DEFAULT_EXCHANGE_INDEX);
  // Once someone types an index, the page's own choice no longer replaces it.
  const indexTyped = useRef(false);
  const [found, setFound] = useState<{ index: string; offers: IndexOffer[]; indexEvents?: number | null; declined: DeclinedStack[] } | null>(null);
  // The index scheduled builds refresh imported stacks from (undefined: none, or unknown).
  const [refreshIndex, setRefreshIndex] = useState<string | undefined>(undefined);
  // The hosts whose new stacks scheduled builds import from that index (importhosts).
  const [refreshHosts, setRefreshHosts] = useState<string[]>([]);
  // Whether scheduled builds import new stacks from that index (from refreshHosts, or any).
  const [refreshNew, setRefreshNew] = useState(false);
  const [scheduleKnown, setScheduleKnown] = useState(false);
  // Days after which an imported stack's copy is flagged as old (kept in this browser).
  const [staleDays, setStaleDays] = useState(staleImportDays);
  // Who refreshes them: the scheduled import (between builds), or scheduled builds.
  const [refreshBy, setRefreshBy] = useState<"import" | "build">("build");
  const [bulk, setBulk] = useState<{ done: number; of: number } | null>(null);
  const [looking, setLooking] = useState(false);
  // This app's version, to say when a copy came from another one.
  const [ownVersion, setOwnVersion] = useState<string | undefined>();
  useEffect(() => { if (inSplunk) void readAppVersion().then(setOwnVersion); }, [inSplunk]);
  const [mode, setMode] = useState<ImportMode>("combine");
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState("");
  const [token, setToken] = useState("");
  const [verify, setVerify] = useState(true);
  const [busy, setBusy] = useState<"export" | "import" | null>(null);
  // How far the import running from here has got (percent: unknown while a step's length is).
  const [progress, setProgress] = useState<{ percent?: number; stage: string } | null>(null);
  const watching = useRef<(() => void) | null>(null);
  useEffect(() => () => watching.current?.(), []);
  /** Show ``first`` now, then what the server says while the import holds the catalog (it
   * writes its progress into the app's status every second), as ``from`` to 100%. */
  const watch = (first: { percent?: number; stage: string }, from = 0) => {
    watching.current?.();
    setProgress(first);
    let live = true;
    const tick = async () => {
      const st = await readBuildStatus().catch(() => null);
      if (!live) return;
      if (st?.state === "importing" && st.progress) {
        setProgress({ percent: from + ((100 - from) * st.progress.percent) / 100, stage: st.progress.stage });
      }
    };
    const timer = window.setInterval(() => { void tick(); }, 1000);
    const stop = () => { live = false; window.clearInterval(timer); };
    watching.current = stop;
    return stop;
  };
  const unwatch = () => { watching.current?.(); watching.current = null; setProgress(null); };
  // The copy being imported from the index (its row says so; the others wait).
  const [importing, setImporting] = useState<string | null>(null);
  // Lookups answered after a newer one started are dropped (the newer one decides).
  const lookups = useRef(0);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<ImportSummary | null>(null);

  const imported = (bundle?.instances ?? []).filter((i) => i.imported);
  const fromIndex = imported.some((i) => i.imported?.index);

  // Look as soon as the index tab opens (and again for another index name, by the button).
  useEffect(() => {
    if (from === "index" && inSplunk && canImport && !found && isIndexName(index)) void look();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [from, inSplunk, canImport]);

  // The page learns the index the scheduled import or builds use after it opens: follow it
  // until one is typed (looking again when the index tab already looked in the old one).
  // Followed once it has stayed the same a moment: it can be the Options field as it is
  // typed, and each name followed is a search of that index.
  useEffect(() => {
    const timer = setTimeout(() => {
      const next = followIndex(defaultIndex, { index, typed: indexTyped.current, looked: from === "index" && inSplunk && canImport && !!found });
      if (next.follow) setIndex(defaultIndex!);
      if (next.look) void look(defaultIndex);
    }, FOLLOW_MS);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [defaultIndex]);

  // Whether scheduled builds refresh the stacks imported from an index, and add new ones.
  useEffect(() => {
    if (!inSplunk || (!fromIndex && from !== "index")) return;
    let live = true;
    Promise.all([readSchedule(), readSchedule(undefined, IMPORT_SCHEDULE_NAME).catch(() => null)])
      .then(([sch, imp]) => {
        if (!live) return;
        // The scheduled import runs more often than builds: what it does is what happens next.
        if (imp?.enabled) {
          const o = importOptions(imp.search);
          setRefreshBy("import");
          setRefreshIndex(o.index);
          setRefreshHosts(o.importNew ? o.importHosts.split(",").map((h) => h.trim()).filter(Boolean) : []);
          setRefreshNew(o.importNew);
        } else {
          setRefreshBy("build");
          setRefreshIndex(sch?.enabled ? scheduledImportIndex(sch.search) : undefined);
          setRefreshHosts(sch?.enabled ? scheduledImportHosts(sch.search) : []);
          setRefreshNew(!!sch?.enabled && scheduledImportNew(sch.search));
        }
        setScheduleKnown(true);
      })
      .catch(() => undefined);
    return () => { live = false; };
  }, [inSplunk, fromIndex, from]);
  const allowedHost = (host: string | undefined) =>
    refreshNew && !!host && (refreshHosts.length === 0 || refreshHosts.some((h) => h.toLowerCase() === host.toLowerCase()));
  const hostList = (hosts: string[], last: string) => hosts.map((h, n) => <span key={h}>{n > 0 && (n === hosts.length - 1 ? last : ", ")}<code>{h}</code></span>);
  // A new stack that two allowed hosts send is left for a person to import.
  const sentByOtherAllowed = (o: IndexOffer, all: IndexOffer[]) =>
    all.some((x) => allowedHost(x.host) && x.host.toLowerCase() !== o.host.toLowerCase() && x.instances.some((i) => o.instances.some((j) => j.id === i.id)));
  const doRemove = async (id: string, name: string, fromIndex: boolean) => {
    // Builds and checks that add new stacks would bring it back from its next copy; the app
    // keeps it out of them now, until a person imports it again.
    const adds = fromIndex && refreshNew ? ` The scheduled ${refreshBy === "import" ? "import" : "build"} adds new stacks from index ${refreshIndex ?? "?"}: it will leave ${name} out from now on.` : "";
    if (!window.confirm(`Remove ${name} from this stack's catalog?${adds} Import it again to bring it back.`)) return;
    setBusy("import");
    setError(null);
    try {
      await removeImported(id);
      onImported();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const doExport = async () => {
    if (!bundle) return;
    setBusy("export");
    setError(null);
    try {
      await exportCatalog(bundle, inSplunk);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  // What other stacks sent to the index (| delvecatexport | collect index=...).
  const look = async (name = index) => {
    const seq = ++lookups.current;
    setLooking(true);
    setError(null);
    try {
      const got = await lookInIndex(name);
      if (seq === lookups.current) setFound({ index: name, ...got });
    } catch (e) {
      if (seq === lookups.current) setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (seq === lookups.current) setLooking(false);
    }
  };
  const importOffer = async (offer: IndexOffer, name: string) => {
    if (mode === "replace" && !window.confirm("Replace this stack's catalog with the imported one? Its own objects will be gone until the next build.")) return;
    setBusy("import");
    setImporting(offerKey(offer));
    setError(null);
    setDone(null);
    watch({ stage: "reading the copy from the index" });
    try {
      setDone(await importCatalog({ source: "index", index: name, generation: offer.generation, host: offer.host, mode }));
      onImported();
      await look(name);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      unwatch();
      setBusy(null);
      setImporting(null);
    }
  };

  // Every stack with a copy not imported yet, or newer than the one imported, one by one.
  const importAll = async (list: IndexOffer[], name: string) => {
    setBusy("import");
    setError(null);
    setDone(null);
    let last: ImportSummary | null = null;
    // Each copy's own notes of what it left out, named by its stacks: the message shows the
    // last summary only.
    const notes: string[] = [];
    try {
      for (const [n, offer] of list.entries()) {
        setBulk({ done: n, of: list.length });
        setImporting(offerKey(offer));
        watch({ stage: `copy ${n + 1} of ${list.length}: reading it from the index` });
        last = await importCatalog({ source: "index", index: name, generation: offer.generation, host: offer.host, mode: "combine" });
        const names = offer.instances.map((i) => i.name).join(", ") || offer.host;
        notes.push(...leftOutOf(last).map((note) => `${names}: ${note}`));
      }
      setDone(last && { ...last, leftOut: notes });
      onImported();
      await look(name);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      if (last) onImported();
    } finally {
      unwatch();
      setBusy(null);
      setImporting(null);
      setBulk(null);
    }
  };

  const doImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (from === "index") {
      if (isIndexName(index)) void look();
      return;
    }
    if (mode === "replace" && !window.confirm("Replace this stack's catalog with the imported one? Its own objects will be gone until the next build.")) return;
    setBusy("import");
    setError(null);
    setDone(null);
    try {
      // A file: sending it is the first fifth of the bar, the import on the server the rest.
      if (from === "file") watch({ percent: 0, stage: "reading the file" }, 20);
      else watch({ stage: "reading the other stack's catalog" });
      const summary = from === "file"
        ? await importCatalog(
          { source: "file", data: bytesToBase64(new Uint8Array(await file!.arrayBuffer())), filename: file!.name, mode },
          undefined,
          (sent, total) => setProgress((p) => (p && p.percent !== undefined && p.percent >= 20 ? p : {
            percent: (20 * sent) / Math.max(1, total),
            stage: sent >= total ? "checking the catalog" : `sending the file (${Math.round((100 * sent) / Math.max(1, total))}%)`,
          })),
        )
        : await importCatalog({ source: "stack", url: url.trim(), token: token.trim(), verify, mode });
      setDone(summary);
      onImported();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      unwatch();
      setBusy(null);
      setToken("");
    }
  };

  // Imported stacks with a newer complete copy from the host they were imported from.
  const waiting = new Set<string>(
    (found?.offers ?? [])
      .filter((o) => offerState(o, bundle) === "newer")
      .flatMap((o) => o.instances.map((x) => x.id).filter((id) => imported.some((i) => i.id === id && i.imported?.index === found?.index && (i.imported?.host ?? "") === o.host))),
  );
  const toTake = found && found.index === index ? newOffers(found.offers, bundle, found.declined) : [];
  // Ignore a new stack (or stop ignoring it): only the app's list of stacks kept out of
  // builds that add new ones is written, not the catalog.
  const setIgnored = async (o: IndexOffer, ignore: boolean, name: string) => {
    setBusy("import");
    setError(null);
    try {
      for (const i of o.instances) await (ignore ? ignoreStack(i.id, o.host) : unignoreStack(i.id));
      await look(name);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="card transfer" id="build-transfer">
      <h2>Export and import</h2>
      <p className="muted small">
        Move a catalog between stacks, for example to see the Enterprise Security search head&apos;s objects on the ad
        hoc search head. <em>Combine</em> keeps this stack&apos;s catalog and adds the other one; importing the same
        stack again replaces its earlier copy, so a regular import keeps it current.
      </p>

      {imported.length > 0 && (
        <>
          <h3>Imported stacks</h3>
          <ul className="plain-list imported-list">
            {imported.map((i) => {
              const days = importAgeDays(i.imported?.at);
              const stale = staleBadge(i.imported, staleDays, scheduleKnown ? refreshIndex : undefined);
              return (
                <li key={i.id}>
                  <strong>{i.name ?? i.id}</strong>{" "}
                  <span className="muted small">
                    from {i.imported?.from?.replace(/^(stack|file) /, "") ?? "?"}
                    {i.imported?.sentAt && <>, copy sent {when(i.imported.sentAt)}</>}
                    {days !== undefined && <>, {days === 0 ? "today" : days === 1 ? "yesterday" : `${days} days ago`}</>}
                    {i.imported?.by && <> by {i.imported.by}</>}
                  </span>
                  {stale && <> <span className="status-label status-warning" title={stale.title}>! {stale.text}</span></>}
                  {waiting.has(i.id) && <> <span className="status-label status-partial" title={`A newer copy from ${i.imported?.host ?? "the same host"} is complete in index ${found?.index}`}>Newer copy waiting in index {found?.index}</span></>}
                  {inSplunk && canImport && (
                    <> <button type="button" className="link-btn small" disabled={busy !== null} onClick={() => void doRemove(i.id, i.name ?? i.id, !!i.imported?.index)}>Remove</button></>
                  )}
                </li>
              );
            })}
          </ul>
          <p className="muted small">
            {fromIndex && scheduleKnown ? (
              refreshIndex ? (
                <>{refreshBy === "import" ? "The scheduled import refreshes" : "Scheduled builds refresh"} the stacks imported from index <code>{refreshIndex}</code> with their newest copy{refreshNew && (refreshHosts.length > 0 ? <>, and add the new stacks that {hostList(refreshHosts, " or ")} send there</> : <>, and add the new stacks any host sends there</>)}.{imported.some((i) => i.imported?.index && i.imported.index !== refreshIndex) && " Stacks imported from another index change only when imported again."}</>
              ) : (
                <>Scheduled builds do not refresh them: turn on <em>Refresh stacks imported from index</em> in Options and save the schedule, or the <em>Scheduled import</em> (Build tab, This Delvecat: Master), or import them again (below).</>
              )
            ) : (
              "They change only when imported again: import them regularly (below) to keep them current."
            )}
          </p>
          <label className="muted small">
            Flag a stack whose copy was sent more than{" "}
            <input type="number" min={1} max={365} value={staleDays} aria-label="Days before a stack is flagged" style={{ width: "4.5em" }}
              onChange={(e) => { const n = Number(e.target.value); if (Number.isInteger(n) && n >= 1 && n <= 365) { setStaleDays(n); setStaleImportDays(n); } }} />{" "}
            days ago (this browser)
          </label>
        </>
      )}

      <h3>Export</h3>
      <p>
        <button type="button" className="btn" onClick={() => void doExport()} disabled={!bundle || busy !== null}>
          {busy === "export" ? "Preparing…" : "Download this catalog"}
        </button>{" "}
        <span className="muted small">A <code>.json.gz</code> file to import on another stack, or to open with <em>Open file</em>.</span>
      </p>

      <h3>Import</h3>
      {!inSplunk ? (
        <p className="muted small">Importing publishes to a stack, so it runs in the Splunk app.</p>
      ) : !canImport ? (
        <p className="notice">Importing needs the <code>delvecat_publisher</code> role (or admin).</p>
      ) : (
        <form className={from === "index" ? "testing-form wide" : "testing-form"} onSubmit={(e) => void doImport(e)}>
          <div className="seg import-from" role="group" aria-label="Import from">
            <button type="button" aria-pressed={from === "stack"} className={from === "stack" ? "active" : undefined} onClick={() => setFrom("stack")}>From another stack</button>
            <button type="button" aria-pressed={from === "file"} className={from === "file" ? "active" : undefined} onClick={() => setFrom("file")}>From a file</button>
            <button type="button" aria-pressed={from === "index"} className={from === "index" ? "active" : undefined} onClick={() => setFrom("index")}>From an index</button>
          </div>
          {from === "index" ? (
            <>
              <label>
                <span>Index</span>
                <span className="index-look">
                  <input type="text" value={index} onChange={(e) => { indexTyped.current = true; setIndex(e.target.value.trim()); }} spellCheck={false} aria-invalid={!isIndexName(index)} />
                  <button type="button" className="btn" disabled={looking || busy !== null || !isIndexName(index)} onClick={() => void look()}>
                    {looking ? "Looking…" : "Look for catalogs"}
                  </button>
                </span>
                <span className="muted small">
                  Where other stacks send their catalogs: <code>| delvecatexport | collect index={index || DEFAULT_EXCHANGE_INDEX}</code> there, or
                  their scheduled build (Schedule, <em>Then send</em>), with their forwarding carrying the index here. Read with your own session.
                </span>
                {scheduleKnown && refreshIndex && isIndexName(index) && index !== refreshIndex && (
                  <span className="notice small">
                    {refreshBy === "import" ? "The scheduled import checks" : "Scheduled builds refresh from"} index <code>{refreshIndex}</code>: stacks
                    imported from <code>{index}</code> are not refreshed by {refreshBy === "import" ? "it" : "them"}.
                  </span>
                )}
              </label>
              {isIndexName(index) && <ExchangeAccess index={index} bundle={bundle} canRead={inSplunk} />}
              {found && found.index === index && (found.offers.length === 0 ? (
                <p className="muted">{emptyIndexText(found.index, found.indexEvents)}</p>
              ) : (
                <div className="table-wrap">
                  <table className="data-table offers"><caption className="visually-hidden">{`Catalogs in index ${found.index}`}</caption>
                    <thead><tr><th>Stack</th><th>Sent by</th><th>Built</th><th>Sent</th><th>Objects</th><th>Size</th><th>Status</th><th /></tr></thead>
                    <tbody>
                      {found.offers.map((o) => {
                        const state = offerState(o, bundle, found.declined);
                        const kept = found.declined.find((d) => o.instances.some((i) => i.id === d.id));
                        const otherHost = importedFromOtherHost(o, bundle);
                        return (
                          <tr key={offerKey(o)}>
                            <td>{o.instances.map((i) => i.name).join(", ")}{o.instances.some((i) => i.name !== i.id) && <div className="muted small">{o.instances.map((i) => i.id).join(", ")}</div>}</td>
                            <td>
                              <code>{o.host || "?"}</code>
                              {o.generator?.version && (
                                <div className={(versionGap(o.generator.version, ownVersion) ?? 0) >= VERSION_GAP ? "error small" : "muted small"}>{versionWords(o.generator.version, ownVersion)}</div>
                              )}
                              {o.provenance?.map((p) => (
                                <div key={p.id} className="muted small">
                                  {o.instances.find((i) => i.id === p.id)?.name ?? p.id}: relayed through {p.via}{p.originSentAt && <>, made {when(p.originSentAt)}</>}{p.originHost && <> on <code>{p.originHost}</code></>}
                                </div>
                              ))}
                            </td>
                            <td>{when(o.generatedAt)}</td>
                            <td>{when(o.sentAt)}</td>
                            <td>{o.objects?.toLocaleString() ?? "—"}</td>
                            <td>{mb(o.bytes)}</td>
                            <td>
                              {state === "incomplete" ? `${STATE_WORDS[state]} (${o.received} of ${o.parts} parts)` : STATE_WORDS[state]}
                              {otherHost !== undefined && state !== "incomplete" && <div className="muted small">The copy imported came from {otherHost ? <code>{otherHost}</code> : "an unknown host"}</div>}
                              {o.newerIncomplete && <div className="muted small">A newer copy is arriving ({o.newerIncomplete.received} of {o.newerIncomplete.parts} parts)</div>}
                              {o.newerUnreadable && <div className="muted small">A newer copy, sent {when(o.newerUnreadable.sentAt)}, is from a newer Licoryx Delvecat: upgrade the app here to take it</div>}
                              {o.newerTooLarge && <div className="muted small">A newer copy, sent {when(o.newerTooLarge.sentAt)}, is too large to read here</div>}
                              {state === "declined" && kept && <div className="muted small">{kept.how === "ignored" ? "Ignored" : "Removed"}{kept.by && <> by {kept.by}</>}{kept.at && <> on {when(kept.at)}</>}: builds and checks that add new stacks leave it out until it is imported</div>}
                              {state === "new" && found.index === refreshIndex && allowedHost(o.host) && !sentByOtherAllowed(o, found.offers) && <div className="muted small">The next scheduled {refreshBy === "import" ? "import" : "build"} adds it{refreshHosts.length > 0 && " (an allowed host)"}</div>}
                            </td>
                            <td>
                              {state !== "own" && state !== "current" && state !== "incomplete" && state !== "unreadable" && state !== "tooLarge" && (
                                <button type="button" className="btn btn-small" disabled={busy !== null} onClick={() => void importOffer(o, found.index)}>
                                  {importing === offerKey(o) ? "Importing…" : state === "new" || state === "declined" ? "Import" : "Import this copy"}
                                </button>
                              )}
                              {(state === "new" || state === "declined") && (
                                <> <button type="button" className="link-btn small" disabled={busy !== null} onClick={() => void setIgnored(o, state === "new", found.index)}
                                  title={state === "new" ? "Builds and checks that add new stacks leave it out (you can still import it here)" : "Let builds and checks that add new stacks take it again"}>
                                  {state === "new" ? "Ignore" : "Stop ignoring"}
                                </button></>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ))}
              {toTake.length > 1 && (
                <p>
                  <button type="button" className="btn" disabled={busy !== null || mode !== "combine"} onClick={() => void importAll(toTake, found!.index)}
                    title={mode !== "combine" ? "Combine only: replacing with several stacks would keep just the last" : undefined}>
                    {bulk ? `Importing ${bulk.done + 1} of ${bulk.of}…` : `Import all new (${toTake.length})`}
                  </button>{" "}
                  <span className="muted small">Each stack not imported yet, or newer than the copy imported, one after the other (combined).</span>
                </p>
              )}
              <p className="muted small">
                Importing records the host that sent the copy: builds that refresh from this index (Options: <em>Refresh stacks imported
                from index</em>) take newer copies of that stack from that host only.{" "}
                {scheduleKnown && refreshIndex === found?.index && refreshNew
                  ? <>{refreshBy === "import" ? "The scheduled import also adds" : "Scheduled builds also add"} the new stacks sent {refreshHosts.length > 0 ? <>by {hostList(refreshHosts, ", ")}</> : "by any host"} (Options: <em>Also import new stacks</em>).</>
                  : <>To have builds add new stacks too, turn on <em>Also import new stacks</em> in Options (from any host, or only those you name).</>}
              </p>
            </>
          ) : from === "stack" ? (
            <>
              <label>
                <span>Stack address</span>
                <input type="text" required value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://es-mystack.splunkcloud.com:8089" autoComplete="off" spellCheck={false} />
                <span className="muted small">Its management port. Not sure it answers? <Link to="/testing">Test the connection</Link> first.</span>
              </label>
              <label>
                <span>Token</span>
                <input type="password" required value={token} onChange={(e) => setToken(e.target.value)} autoComplete="new-password" spellCheck={false}
                  placeholder="A token of an account with delvecat_user there" />
                <span className="muted small">Used once to read its published catalog; not stored.</span>
              </label>
              <label className="sort"><input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} /> Verify the TLS certificate</label>
            </>
          ) : (
            <label>
              <span>Catalog file</span>
              <input type="file" accept=".gz,.json,application/json,application/gzip" required onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
              <span className="muted small">A file from <em>Download this catalog</em> on the other stack, or from <code>delvecat-ingest</code> (not sharded).</span>
            </label>
          )}
          <fieldset className="transfer-mode">
            <legend>How</legend>
            <label className="choice"><input type="radio" name="mode" checked={mode === "combine"} onChange={() => setMode("combine")} /> Combine with this stack&apos;s catalog</label>
            <label className="choice"><input type="radio" name="mode" checked={mode === "replace"} onChange={() => setMode("replace")} /> Replace this stack&apos;s catalog</label>
          </fieldset>
          {from !== "index" && (
            <div>
              <button type="submit" className="btn btn-primary" disabled={busy !== null || (from === "file" ? !file : !url.trim() || !token.trim())}>
                {busy === "import" ? "Importing…" : "Import"}
              </button>
            </div>
          )}
        </form>
      )}
      {busy === "import" && progress && <ImportProgress percent={progress.percent} stage={progress.stage} />}
      {error && <p className="error" role="alert">{error}</p>}
      {done && (
        <p className="notice" role="status">
          Imported from {done.source}: {done.before.toLocaleString()} → {done.after.toLocaleString()} objects, now {done.instances.map((i) => i.name).join(", ")}.
          {done.replacedInstances?.length ? ` Replaced the earlier copy of ${done.replacedInstances.join(", ")}.` : ""}
          {done.splunkbase && ` Its apps compared with Splunkbase here: ${done.splunkbase.updatesAvailable.toLocaleString()} with a newer version, ${done.splunkbase.archived.toLocaleString()} archived.`}
          {leftOutWords(leftOutOf(done))}
        </p>
      )}
    </section>
  );
}
