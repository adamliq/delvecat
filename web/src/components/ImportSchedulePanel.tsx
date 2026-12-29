import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  checkDoneWords,
  checkStoppedWords,
  checkSummary,
  cronProblem,
  DEFAULT_IMPORT_CRON,
  DEFAULT_IMPORT_OPTIONS,
  describeImport,
  FREQUENCIES,
  importCron,
  importOptions,
  importOptionsProblem,
  importSearch,
  importWhen,
  intervalWords,
  neverSaved,
  overdue,
  readImportCheck,
  runSummary,
  sameMinute,
  senderState,
  waitingWords,
  type ImportCheck,
  type ImportSender,
  type ImportOptions,
  type ImportWhen,
} from "../lib/importSchedule";
import { describe as describeBuild, IMPORT_SCHEDULE_NAME, isAppSearch, readSchedule, saveSchedule, type Schedule } from "../lib/schedule";
import { jobState, startSearch, type DelvecatRole } from "../lib/splunkBuild";
import { DEFAULT_EXCHANGE_INDEX, exchangeIndex, isIndexName } from "../lib/transfer";
import { CopyLimitsFields } from "./CopyLimitsFields";
import { RetentionNote } from "./RetentionNote";
import { ExchangeAccess } from "./ExchangeAccess";
import type { CatalogBundle } from "../generated/catalog";
import { nextRunLabel } from "./SchedulePanel";
import { readAppVersion, VERSION_GAP, versionGap, versionWords } from "../lib/sending";

const POLL_MS = 2000;
// Check now stops following its search after this many failed looks in a row, or this long.
const POLL_FAILURES = 5;
const POLL_LIMIT_MS = 30 * 60 * 1000;
const PROBLEM_ID = "import-schedule-problem";
const when = (iso?: string) => (iso ? new Date(iso).toLocaleString() : "");

/**
 * For a master Delvecat: check the exchange index on a schedule and import the newer catalogs
 * of the stacks imported from it (and new stacks, when chosen), without a build. The app's own
 * report "Licoryx Delvecat - scheduled import", off until turned on here. Offered only while
 * This Delvecat is Master; when it is on otherwise, it says so and can be turned off.
 */
/** What the panel offers: nothing (not a master, and the import is off; or the role is not
 * known yet: undefined while the Build page is still reading it), the form (a master), or
 * only turning off (on, while This Delvecat is a slave or neither, "" ). */
export function importPanelMode(role: DelvecatRole | "" | undefined, schedule: Pick<Schedule, "enabled"> | null | undefined): "hidden" | "form" | "turnOff" {
  if (role === undefined) return "hidden";
  if (role === "master") return "form";
  return schedule?.enabled ? "turnOff" : "hidden";
}

/** Whether checks run (the schedule on, and This Delvecat a master), so that what the last
 * one found is current: the Build page counts the stacks it left waiting only then. */
export function checksRun(role: DelvecatRole | "" | undefined, schedule: Pick<Schedule, "enabled"> | null | undefined): boolean {
  return !!schedule?.enabled && importPanelMode(role, schedule) === "form";
}

const SENDER_WORDS = {
  current: "Current: the copy taken here is its newest",
  arriving: "A newer copy is arriving",
  stuck: "A newer copy has been incomplete for over an hour",
  quiet: "No copy sent",
  missing: "No copy in the index",
  notImported: "Not imported here",
  waiting: "A newer complete copy, not taken yet",
  unreadable: "Its newest copy is from a newer Licoryx Delvecat",
} as const;

/** One sender's state, as words (and the hint, where there is something to do). */
function senderText(s: ImportSender, now: number): { text: string; tone: "ok" | "warning" | "muted"; hint?: string } {
  const { state, days } = senderState(s, now);
  const n = s.newerIncomplete;
  if (state === "arriving" || state === "stuck") {
    const parts = n ? ` (${n.received} of ${n.parts} parts)` : "";
    return state === "stuck"
      ? { text: `${SENDER_WORDS.stuck}${parts}`, tone: "warning", hint: "Parts may be cut or dropped on the way: check TRUNCATE (or the collect limits) for the sender's sourcetype and that every forwarding tier passes the index." }
      : { text: `${SENDER_WORDS.arriving}${parts}`, tone: "muted" };
  }
  if (state === "quiet") return { text: `No copy sent for ${days} days`, tone: "warning", hint: "Check that the sender's scheduled build still runs and sends (Then send), and its forwarding." };
  if (state === "missing") return { text: `${SENDER_WORDS.missing}${days !== undefined ? ` (the copy taken was sent ${days} days ago)` : ""}`, tone: "warning", hint: "The sender stopped sending, or its copies aged out of the index." };
  if (state === "current") {
    return s.unchanged
      ? { text: "Current: it sent the same catalog again (nothing changed there), so it was not read again", tone: "ok" }
      : { text: SENDER_WORDS.current, tone: "ok" };
  }
  return { text: SENDER_WORDS[state], tone: "muted" };
}

export function ImportSchedulePanel({ role, onImported, onCheck, onIndex, buildIndex, importedIndexes, bundle, initial }: {
  /** This Delvecat's role; undefined until the Build page knows it ("" for neither). */
  role: DelvecatRole | "" | undefined;
  onImported: () => void;
  /** Told the last check once it is read (the Build page counts the stacks that wait). */
  onCheck?: (c: ImportCheck | null) => void;
  /** Told the index the scheduled import checks while checks run (undefined otherwise), so
   * the Build page starts Look for catalogs and its Options from the same one. */
  onIndex?: (index: string | undefined) => void;
  /** The index builds refresh imported stacks from (Options), if any. */
  buildIndex?: string;
  /** The indexes the stacks in the catalog were imported from. */
  importedIndexes?: (string | undefined)[];
  /** What it starts with before Splunk answers (tests). */
  initial?: { current: Schedule | null; build?: Schedule | null; last?: ImportCheck | null };
  /** The catalog, for the roles that can search the index (as the last build read them). */
  bundle?: Pick<CatalogBundle, "instances" | "entities"> | null;
}) {
  // undefined while loading (or when it could not be read); null when the report is not in the app.
  const [current, setCurrent] = useState<Schedule | null | undefined>(initial?.current);
  const [build, setBuild] = useState<Schedule | null>(initial?.build ?? null);
  const [last, setLast] = useState<ImportCheck | null>(initial?.last ?? null);
  const [timing, setWhen] = useState<ImportWhen>(importWhen(initial?.current?.cron || DEFAULT_IMPORT_CRON));
  // Never saved: start from the index named elsewhere on the page, not always the default.
  const startIndex = exchangeIndex({ build: buildIndex, imported: importedIndexes });
  const startFrom = (s: Schedule): ImportOptions => (neverSaved(s) ? { ...importOptions(s.search), index: startIndex } : importOptions(s.search));
  const [opts, setOpts] = useState<ImportOptions>(initial?.current ? startFrom(initial.current) : DEFAULT_IMPORT_OPTIONS);
  // Once someone types an index, what the page learns later does not replace it.
  const indexTouched = useRef(false);
  const [announce, setAnnounce] = useState("");
  const [busy, setBusy] = useState<"save" | "run" | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const live = useRef(true);
  useEffect(() => () => { live.current = false; }, []);

  // Held in a ref: a new callback each render must not read the check again.
  const told = useRef(onCheck);
  told.current = onCheck;
  const loadLast = useCallback(() => readImportCheck().then((c) => { if (live.current) setLast(c); return c; }).catch(() => undefined), []);
  // Told only while checks run (on, and This Delvecat a master): what an old check found
  // otherwise stays, as no check comes to clear it.
  const counting = checksRun(role, current);
  useEffect(() => { told.current?.(counting ? last : null); }, [counting, last]);
  // A failure to read it keeps what is shown and says why.
  const load = useCallback(() =>
    Promise.all([readSchedule(undefined, IMPORT_SCHEDULE_NAME), readSchedule().catch(() => null)])
      .then(([s, b]) => {
        if (!live.current) return;
        setCurrent(s);
        setBuild(b);
        if (s?.cron) setWhen(importWhen(s.cron));
        if (s?.search) setOpts(importOptions(s.search));
      })
      .catch((e: Error) => setError(e.message)), []);
  useEffect(() => { void load(); void loadLast(); }, [load, loadLast]);
  // To say which version each sender runs next to this one.
  const [ownVersion, setOwnVersion] = useState<string | undefined>();
  useEffect(() => { void readAppVersion().then((v) => { if (live.current) setOwnVersion(v); }); }, []);
  // The build options and the catalog can be read after the report: prefill again then.
  useEffect(() => {
    if (current && neverSaved(current) && !indexTouched.current) setOpts((o) => (o.index === startIndex ? o : { ...o, index: startIndex }));
  }, [current, startIndex]);
  const toldIndex = useRef(onIndex);
  toldIndex.current = onIndex;
  const checkedIndex = counting && current ? importOptions(current.search).index : undefined;
  useEffect(() => { toldIndex.current?.(checkedIndex); }, [checkedIndex]);

  if (current === undefined) {
    // Only a master is told: the panel is not for the others.
    return error && role === "master" ? (
      <section className="card" id="build-import-schedule">
        <h2>Scheduled import</h2>
        <p className="error">{error}</p>
      </section>
    ) : null;
  }
  const mode = importPanelMode(role, current);
  const master = mode === "form";
  // Not offered to a slave or a Delvecat of neither role, unless it is on already.
  if (mode === "hidden") return null;
  if (current === null) {
    return (
      <section className="card" id="build-import-schedule">
        <h2>Scheduled import</h2>
        <p className="muted">The scheduled import report is not in this app (it ships with version 0.178 and later).</p>
      </section>
    );
  }

  const cron = importCron(timing);
  const optionsProblem = importOptionsProblem(opts);
  const cronIssue = timing.frequency === "custom" ? cronProblem(cron) : "";
  const problem = [optionsProblem, cronIssue].filter(Boolean).join(" ");
  const indexBad = optionsProblem.startsWith("Not an index");
  const hostsBad = optionsProblem.startsWith("Not host");
  const described = (bad: boolean) => (bad ? { "aria-invalid": true, "aria-describedby": PROBLEM_ID } : { "aria-invalid": false });
  const search = importSearch(opts);
  const clash = !!build?.enabled && sameMinute(build.cron, cron);
  // Builds that refresh from one index and checks of another leave each other's stacks alone.
  const differs = master && !!buildIndex && isIndexName(buildIndex) && !indexBad && buildIndex !== opts.index.trim() ? buildIndex : "";
  // A report turned off with the shipped index reads as never saved: say that the index was
  // filled in here, so that Turn on saving another one is not a surprise.
  const reportIndex = importOptions(current.search).index;
  const prefilled = master && neverSaved(current) && !indexBad && opts.index.trim() !== reportIndex ? reportIndex : "";
  const save = async (enabled: boolean) => {
    setBusy("save");
    setError(null);
    setMessage(null);
    try {
      // Turning off keeps the search and time saved before; the app's endpoint writes the
      // search from these options (the report runs as Splunk's system user).
      await saveSchedule(enabled
        ? { report: "import", enabled, cron, options: { ...opts, index: opts.index.trim() } }
        : { report: "import", enabled });
      setMessage(enabled ? `Scheduled: index ${opts.index.trim()} will be checked ${describeImport(cron)} (Splunk's clock).` : "The scheduled import is off.");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };
  // Once now, with these options, as you: the result shows below like a scheduled check's.
  const runNow = async () => {
    setBusy("run");
    setError(null);
    setMessage(null);
    setAnnounce("");
    try {
      const sid = await startSearch(search, "the import", undefined);
      const until = Date.now() + POLL_LIMIT_MS;
      let stopped: { why: string; failed: boolean } | null = null;
      for (let failures = 0; ; ) {
        await new Promise((r) => setTimeout(r, POLL_MS));
        if (!live.current) return;
        const job = await jobState(sid).catch(() => undefined);
        if (job === null || (job && (job.isDone || job.isFailed))) {
          if (job?.messages.length) stopped = { why: job.messages.join("; "), failed: true };
          else if (job?.isFailed) stopped = { why: `Search ${sid} failed: see it in Splunk's Jobs.`, failed: true };
          if (stopped) setError(stopped.why);
          break;
        }
        failures = job ? 0 : failures + 1;
        // Splunk not answering about the search: stop waiting here, it may still finish.
        if (failures >= POLL_FAILURES || Date.now() > until) {
          stopped = { why: `Could not follow the check (search ${sid}). See the search in Splunk's Jobs; the last check below is reloaded.`, failed: false };
          setError(stopped.why);
          break;
        }
      }
      const c = await loadLast();
      // The live region said "Checking the index"; without this it would go quiet and the
      // result, shown in the Last check box, never be read out. When the search was not
      // seen to finish, the reason is read out instead (the error line is not announced).
      if (live.current) setAnnounce(stopped ? checkStoppedWords(stopped) : c === undefined ? "Check done, but its result could not be read." : checkDoneWords(c, sid));
      onImported();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (live.current) setBusy(null);
    }
  };
  const num = (v: string, max: number) => Math.min(max, Math.max(0, Number(v) || 0));
  const saved = importOptions(current.search);
  const problems = (last?.reports ?? []).filter((r) => r.status !== "ok");
  const now = Date.now();
  // The scheduler stopped running it (skipped, down, or disabled outside this page): the last
  // check is then old, and nothing else would say so.
  const late = master && current.enabled ? overdue(current.cron, last?.finishedAt ?? last?.startedAt, now, current.updated) : null;
  const waiting = counting ? last?.needsDecision ?? [] : [];

  return (
    <section className="card import-schedule" id="build-import-schedule">
      <h2>Scheduled import</h2>
      {!master ? (
        <div className="notice">
          <p>
            The scheduled import is on ({describeImport(current.cron)}, index <code>{saved.index}</code>), but This Delvecat is not
            set to <strong>Master</strong> in Options. It is meant for the Delvecat other stacks send their catalogs to: turn it off
            here, or choose Master.
          </p>
          {current.canWrite && (
            <button type="button" className="btn btn-small" disabled={busy !== null} onClick={() => void save(false)}>Turn off</button>
          )}
        </div>
      ) : (
        <>
          <p>
            {current.enabled
              ? <>Checks index <code>{saved.index}</code> {describeImport(current.cron)}{current.nextRun ? <>; next at {nextRunLabel(current.nextRun)}</> : null}{saved.importNew ? <>, and adds new stacks {saved.importHosts ? <>from {saved.importHosts}</> : "from any host"}</> : null}.</>
              : <>Off: stacks imported from an index are refreshed only by builds (Options: <em>Refresh stacks imported from index</em>) or by hand (Imports tab).</>}
          </p>
          {current.enabled && current.search && !isAppSearch(current.search, IMPORT_SCHEDULE_NAME) && (
            <p className="notice small">
              The report&apos;s saved search is not one this page writes (it was changed outside the app). Update the schedule to
              replace it with the options below, or ask an admin to check it: it runs as Splunk&apos;s system user.
            </p>
          )}
          <p className="muted small">
            Between builds, looks in the index other stacks send their catalogs to for a newer complete copy of each stack imported
            from it (from the same host only) and imports it, without building this Splunk: its own part stays as it is. The catalog
            is published only when a copy was taken. While a build or an import runs, the check is skipped and says so; a build that starts while it writes waits for it. It runs as
            the app&apos;s own report &quot;{IMPORT_SCHEDULE_NAME}&quot;, as Splunk&apos;s system user, which must be able to search
            the index. Step by step: <Link to="/help#master-slave">Setting up a master and slaves</Link> (Help).
          </p>
          {isIndexName(opts.index.trim()) && <ExchangeAccess index={opts.index.trim()} bundle={bundle} />}
          {current.canWrite ? (
            <form className="import-schedule-form" onSubmit={(e) => { e.preventDefault(); void save(true); }}>
              <label>Index
                <input type="text" value={opts.index} list="delvecat-import-index" {...described(indexBad)}
                  onChange={(e) => { indexTouched.current = true; setOpts({ ...opts, index: e.target.value.trim() }); }} spellCheck={false} placeholder={DEFAULT_EXCHANGE_INDEX} />
                <datalist id="delvecat-import-index"><option value={DEFAULT_EXCHANGE_INDEX} /></datalist>
              </label>
              <label>How often
                <select value={timing.frequency} onChange={(e) => setWhen({ ...timing, frequency: e.target.value as ImportWhen["frequency"], cron: timing.frequency === "custom" ? timing.cron : cron })}>
                  {FREQUENCIES.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}
                </select>
              </label>
              {timing.frequency === "daily" && (
                <label>At
                  <input type="time" className="time-input" aria-label="Time"
                    value={`${String(timing.hour).padStart(2, "0")}:${String(timing.minute).padStart(2, "0")}`}
                    onChange={(e) => {
                      const [h, m] = e.target.value.split(":");
                      setWhen({ ...timing, hour: num(h, 23), minute: num(m, 59) });
                    }} />
                </label>
              )}
              {timing.frequency === "custom" && (
                <label>Cron expression
                  <input type="text" value={timing.cron} onChange={(e) => setWhen({ ...timing, cron: e.target.value })} placeholder={DEFAULT_IMPORT_CRON}
                    spellCheck={false} {...described(!!cronIssue)} />
                </label>
              )}
              <label className="sort schedule-send">
                <input type="checkbox" checked={opts.importNew} onChange={(e) => setOpts({ ...opts, importNew: e.target.checked })} />
                Also import new stacks sent there
              </label>
              {opts.importNew && (
                <>
                  <label>Only from hosts (optional)
                    <input type="text" value={opts.importHosts} placeholder="any host; or e.g. es-sh01, idx-cm.example.com" autoComplete="off" spellCheck={false}
                      {...described(hostsBad)} onChange={(e) => setOpts({ ...opts, importHosts: e.target.value })} />
                  </label>
                  <p className="muted small">
                    Never this stack&apos;s own, nor one imported already; a new stack two hosts send waits for you (Imports tab). A
                    sender can claim any host name: let only the stacks meant to send forward here, or name only hosts whose forwarding
                    you control.
                  </p>
                </>
              )}
              <CopyLimitsFields value={opts} onChange={(l) => setOpts({ ...opts, ...l })} />
              {prefilled && (
                <p className="muted small">
                  Index filled in from the one this Delvecat uses elsewhere; the report itself names <code>{prefilled}</code>.
                  Turn on saves <code>{opts.index.trim()}</code>.
                </p>
              )}
              {differs && (
                <p className="notice small">
                  Builds refresh the stacks imported from index <code>{differs}</code> (Options: <em>Refresh stacks imported from
                  index</em>), but this checks <code>{opts.index.trim()}</code>: each leaves the stacks imported from the other
                  alone. Use the same index in both, unless two are meant.
                </p>
              )}
              {problem && <p className="error small" id={PROBLEM_ID} role="alert">{problem}</p>}
              {clash && (
                <p className="notice small">
                  The scheduled build ({describeBuild(build!.cron)}) can start in the same minute: the import would be skipped while
                  the build runs, or the build would wait for the import to finish writing. Choose another time.
                </p>
              )}
              <div className="schedule-actions">
                <button type="submit" className="btn" disabled={busy !== null || !cron || !!problem}>{current.enabled ? "Update the schedule" : "Turn on"}</button>
                {current.enabled && <button type="button" className="btn btn-small" disabled={busy !== null} onClick={() => void save(false)}>Turn off</button>}
                <button type="button" className="btn btn-small" disabled={busy !== null || !!optionsProblem} onClick={() => void runNow()}>
                  {busy === "run" ? "Checking…" : "Check now"}
                </button>
              </div>
            </form>
          ) : (
            <p className="muted small">Only catalog publishers (delvecat_publisher) and admins can change the scheduled import.</p>
          )}
        </>
      )}
      {late && (
        <p className="notice small" role="status">
          No check has run since {when(late.since)} (expected every {intervalWords(late.every)}). The scheduler may be skipping it or
          not running it: look for the report in Splunk&apos;s scheduler logs (<code>index=_internal sourcetype=scheduler savedsearch_name=&quot;{IMPORT_SCHEDULE_NAME}&quot;</code>).
        </p>
      )}
      {last && (
        <div className={`build-status-box${last.state === "failed" ? " failed" : ""}`}>
          <h3>Last check: {checkSummary(last)}</h3>
          <p>
            {last.message.charAt(0).toUpperCase() + last.message.slice(1)}
            {last.finishedAt ? <> · {when(last.finishedAt)}</> : null}
            {last.user ? <> · by {last.user}</> : null}
          </p>
          {(last.failuresInRow ?? 0) > 1 && (
            <p className="error small">{last.failuresInRow} checks in a row failed{last.failingSince ? <> since {when(last.failingSince)}</> : null}.</p>
          )}
          {(last.skippedInRow ?? 0) > 1 && (
            <p className="notice small">{last.skippedInRow} checks in a row were skipped{last.skippingSince ? <> since {when(last.skippingSince)}</> : null}: a build or an import held the catalog each time.</p>
          )}
          {waiting.length > 0 && (
            <p className="notice small">
              <strong>{waitingWords(waiting.length)}</strong> (as of the last check, {when(last.finishedAt ?? last.startedAt)}): {waiting.join(", ")}. No check adds them (they come from several hosts, or
              from a newer version): <Link to="/build?tab=imports&section=build-transfer">import or ignore them in the Imports tab</Link>.
            </p>
          )}
          <p className="small">
            {last.lastImported
              ? <>Last import: {when(last.lastImported.at)}, added {last.lastImported.added.length}, refreshed {last.lastImported.refreshed.length}{[...last.lastImported.added, ...last.lastImported.refreshed].length > 0 && <span className="muted"> ({[...last.lastImported.added, ...last.lastImported.refreshed].join(", ")})</span>}.</>
              : <span className="muted">No check has imported anything yet.</span>}
          </p>
          {problems.length > 0 && (
            <ul className="small">
              {problems.map((r, n) => <li key={n} className={r.status === "failed" ? "error" : r.status === "decide" ? "notice" : "muted"}>{r.message}</li>)}
            </ul>
          )}
          {(last.senders?.length ?? 0) > 0 && (
            <details className="small">
              <summary>Senders ({last.senders!.length}){last.senders!.some((x) => senderText(x, now).tone === "warning") ? " · some need a look" : ""}</summary>
              <div className="table-wrap"><table className="data-table"><caption className="visually-hidden">Senders</caption>
                <thead><tr><th>Stack</th><th>Host</th><th>Newest copy sent</th><th>Taken here</th><th>Status</th></tr></thead>
                <tbody>
                  {last.senders!.map((x) => {
                    const t = senderText(x, now);
                    return (
                      <tr key={`${x.host}|${x.ids.join(",")}`}>
                        <td>
                          {x.stack}
                          {x.via && <div className="muted">relayed through {x.via}</div>}
                          {x.senderVersion && (
                            <div className={(versionGap(x.senderVersion, ownVersion) ?? 0) >= VERSION_GAP ? "error" : "muted"}>
                              {versionWords(x.senderVersion, ownVersion)}
                            </div>
                          )}
                        </td>
                        <td><code>{x.host || "?"}</code></td>
                        <td>{when(x.newestSentAt) || "—"}</td>
                        <td>{x.heldGeneration ? when(x.heldSentAt) || "yes" : "—"}</td>
                        <td className={t.tone === "warning" ? "error" : t.tone === "muted" ? "muted" : undefined}>
                          {t.text}{t.hint && <div className="muted">{t.hint}</div>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table></div>
              <p className="muted">As the last check saw index <code>{last.index ?? saved.index}</code>.</p>
            </details>
          )}
          <RetentionNote index={last.index ?? saved.index} gaps={(last.senders ?? []).map((x) => x.sendGap)} />
          {(last.runs?.length ?? 0) > 1 && (
            <details className="small">
              <summary>Recent checks ({last.runs!.length})</summary>
              <div className="table-wrap"><table className="data-table"><caption className="visually-hidden">Recent checks</caption>
                <thead><tr><th>Finished</th><th>Result</th><th>Added</th><th>Refreshed</th><th>Problem</th></tr></thead>
                <tbody>
                  {last.runs!.map((r, n) => (
                    <tr key={n} className={r.state === "failed" ? "error" : undefined}>
                      <td>{when(r.finishedAt ?? r.startedAt) || "—"}</td>
                      <td>{runSummary(r.state, r.decide ?? 0)}</td>
                      <td>{r.added}</td>
                      <td>{r.refreshed}</td>
                      <td>{r.problem ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table></div>
            </details>
          )}
        </div>
      )}
      {/* Check now's progress and result (the saved message is announced by its own status line). */}
      <p className="visually-hidden" aria-live="polite">{busy === "run" ? "Checking the index" : announce}</p>
      {message && <p className="ok" role="status">{message}</p>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}
