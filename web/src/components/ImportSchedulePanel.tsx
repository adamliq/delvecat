import { useCallback, useEffect, useRef, useState } from "react";
import {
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
  readImportCheck,
  sameMinute,
  type ImportCheck,
  type ImportOptions,
  type ImportWhen,
} from "../lib/importSchedule";
import { describe as describeBuild, IMPORT_SCHEDULE_NAME, readSchedule, saveSchedule, type Schedule } from "../lib/schedule";
import { jobState, startSearch, type DelvecatRole } from "../lib/splunkBuild";
import { DEFAULT_EXCHANGE_INDEX } from "../lib/transfer";
import { nextRunLabel } from "./SchedulePanel";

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

export function ImportSchedulePanel({ role, onImported, initial }: {
  /** This Delvecat's role; undefined until the Build page knows it ("" for neither). */
  role: DelvecatRole | "" | undefined;
  onImported: () => void;
  /** What it starts with before Splunk answers (tests). */
  initial?: { current: Schedule | null; build?: Schedule | null; last?: ImportCheck | null };
}) {
  // undefined while loading (or when it could not be read); null when the report is not in the app.
  const [current, setCurrent] = useState<Schedule | null | undefined>(initial?.current);
  const [build, setBuild] = useState<Schedule | null>(initial?.build ?? null);
  const [last, setLast] = useState<ImportCheck | null>(initial?.last ?? null);
  const [timing, setWhen] = useState<ImportWhen>(importWhen(initial?.current?.cron || DEFAULT_IMPORT_CRON));
  const [opts, setOpts] = useState<ImportOptions>(initial?.current ? importOptions(initial.current.search) : DEFAULT_IMPORT_OPTIONS);
  const [busy, setBusy] = useState<"save" | "run" | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const live = useRef(true);
  useEffect(() => () => { live.current = false; }, []);

  const loadLast = useCallback(() => readImportCheck().then((c) => { if (live.current) setLast(c); }).catch(() => undefined), []);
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
  const save = async (enabled: boolean) => {
    setBusy("save");
    setError(null);
    setMessage(null);
    try {
      // Turning off keeps the search and time saved before.
      await saveSchedule(enabled ? { enabled, cron, search } : { enabled, cron: current.cron || cron, search: current.search || search }, undefined, IMPORT_SCHEDULE_NAME);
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
    try {
      const sid = await startSearch(search, "the import", undefined);
      const until = Date.now() + POLL_LIMIT_MS;
      for (let failures = 0; ; ) {
        await new Promise((r) => setTimeout(r, POLL_MS));
        if (!live.current) return;
        const job = await jobState(sid).catch(() => undefined);
        if (job === null || (job && (job.isDone || job.isFailed))) {
          if (job?.messages.length) setError(job.messages.join("; "));
          break;
        }
        failures = job ? 0 : failures + 1;
        // Splunk not answering about the search: stop waiting here, it may still finish.
        if (failures >= POLL_FAILURES || Date.now() > until) {
          setError(`Could not follow the check (search ${sid}). See the search in Splunk's Jobs; the last check below is reloaded.`);
          break;
        }
      }
      await loadLast();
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
          <p className="muted small">
            Between builds, looks in the index other stacks send their catalogs to for a newer complete copy of each stack imported
            from it (from the same host only) and imports it, without building this Splunk: its own part stays as it is. The catalog
            is published only when a copy was taken. While a build or an import runs, the check is skipped and says so; a build that starts while it writes waits for it. It runs as
            the app&apos;s own report &quot;{IMPORT_SCHEDULE_NAME}&quot;, as Splunk&apos;s system user, which must be able to search
            the index.
          </p>
          {current.canWrite ? (
            <form className="import-schedule-form" onSubmit={(e) => { e.preventDefault(); void save(true); }}>
              <label>Index
                <input type="text" value={opts.index} list="delvecat-import-index" {...described(indexBad)}
                  onChange={(e) => setOpts({ ...opts, index: e.target.value.trim() })} spellCheck={false} placeholder={DEFAULT_EXCHANGE_INDEX} />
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
      {last && (
        <div className={`build-status-box${last.state === "failed" ? " failed" : ""}`}>
          <h3>Last check: {checkSummary(last)}</h3>
          <p>
            {last.message.charAt(0).toUpperCase() + last.message.slice(1)}
            {last.finishedAt ? <> · {when(last.finishedAt)}</> : null}
            {last.user ? <> · by {last.user}</> : null}
          </p>
          {problems.length > 0 && (
            <ul className="small">
              {problems.map((r, n) => <li key={n} className={r.status === "failed" ? "error" : "muted"}>{r.message}</li>)}
            </ul>
          )}
        </div>
      )}
      <p className="visually-hidden" aria-live="polite">{message ?? (busy === "run" ? "Checking the index" : "")}</p>
      {message && <p className="ok" role="status">{message}</p>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}
