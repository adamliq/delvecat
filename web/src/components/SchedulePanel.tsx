import { useEffect, useRef, useState } from "react";
import { buildScheduleOptions, DAYS, describe, fromCron, IMPORT_SCHEDULE_NAME, isAppSearch, readSchedule, saveSchedule, toCron, type Schedule, type When } from "../lib/schedule";
import { limitsOf, limitsProblem, type BuildOptions, type CopyLimits, type DelvecatRole } from "../lib/splunkBuild";
import { CopyLimitsFields } from "./CopyLimitsFields";
import { DEFAULT_EXCHANGE_INDEX, isIndexName } from "../lib/transfer";
import { cronProblem, describeImport, intervalWords, overdue, sameMinute } from "../lib/importSchedule";
import { KEEP_ALIVE_DAYS, MAX_KEEP_ALIVE, relayProblem, sendOptionsOf, type LastSent as Sent, type SendOptions } from "../lib/sending";
import { LastSent } from "./LastSent";

const PROBLEM_ID = "build-schedule-problem";

/** The index a scheduled search sends the catalog to (``send=true | collect index=``). */
export const sentTo = (search: string): string | undefined => / send=true \| collect index=([A-Za-z0-9_][A-Za-z0-9_-]*)\s*$/.exec(search)?.[1];

/** When the next scheduled run is: in the viewer's time when it reads as a date, else as Splunk gave it. */
export function nextRunLabel(nextRun: string): string {
  const d = new Date(nextRun);
  return Number.isNaN(d.getTime()) ? nextRun : d.toLocaleString();
}

/** What the panel says about sending, by This Delvecat's role: a slave reaches its master only
 * by sending, so it is told when its schedule is off or does not send; a master is what others
 * send to, so it is told when it would send its own catalog too. */
export function roleNotice(role: DelvecatRole | "" | undefined, current: Pick<Schedule, "enabled" | "search">, send: boolean): "slaveOff" | "slaveNoSend" | "masterSends" | null {
  if (role === "slave") return !current.enabled ? "slaveOff" : sentTo(current.search) ? null : "slaveNoSend";
  if (role === "master" && (send || (current.enabled && !!sentTo(current.search)))) return "masterSends";
  return null;
}

/** Build on a schedule: the app's own scheduled report of | delvecatbuild, with the parts
 * and options chosen above (not saved while ``blocked`` says why not). The app's schedule
 * endpoint writes the search from these options. */
export function SchedulePanel({ options, blocked, role, lastRun, initial, initialImport, imported, initialLastSent }: {
  options: BuildOptions;
  /** The stacks imported here, which a scheduled build can relay (send on too). */
  imported?: { id: string; name: string }[];
  /** What was sent last, before Splunk answers (tests). */
  initialLastSent?: Sent | null;
  blocked?: string;
  /** When the last build finished, from the build status (undefined: none, unknown, or one is
   * running): a schedule that is on and has not built for a few intervals is flagged. */
  lastRun?: string;
  /** This Delvecat's role; undefined until the Build page knows it ("" for neither). */
  role?: DelvecatRole | "";
  /** What it starts with before Splunk answers (tests). */
  initial?: Schedule | null;
  /** The scheduled import as it starts (tests), for the same-minute notice. */
  initialImport?: Schedule | null;
}) {
  // undefined while loading (or when it could not be read); null when the report is not in the app.
  const [current, setCurrent] = useState<Schedule | null | undefined>(initial);
  // The scheduled import: a build in the same minute makes one of them skip or wait.
  const [imports, setImports] = useState<Schedule | null>(initialImport ?? null);
  const [when, setWhen] = useState<When>(fromCron(initial?.cron || "17 2 * * *"));
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Send this stack's catalog to an index after each scheduled build (to the master).
  const initialTo = initial ? sentTo(initial.search) : undefined;
  const [send, setSend] = useState(!!initialTo || (role === "slave" && !!initial && !initial.enabled));
  const [sendIndex, setSendIndex] = useState(initialTo ?? DEFAULT_EXCHANGE_INDEX);
  // Once someone ticks or unticks Then send, the role no longer ticks it for them.
  const touched = useRef(false);
  // The size limits for copies the build reads from the index, as saved (so saving again
  // keeps those set by hand).
  const [limits, setLimits] = useState<CopyLimits>(limitsOf(initial?.search));
  // How it sends (relay, send even when unchanged, keep-alive), as saved.
  const [sendOpts, setSendOpts] = useState<SendOptions>(sendOptionsOf(initial?.search));

  // A failure to read it keeps what is shown (the form, after a save) and says why.
  const load = () =>
    Promise.all([readSchedule(), readSchedule(undefined, IMPORT_SCHEDULE_NAME).catch(() => null)])
      .then(([s, imp]) => {
        setCurrent(s);
        setImports(imp);
        if (s?.cron) setWhen(fromCron(s.cron));
        setLimits(limitsOf(s?.search));
        setSendOpts(sendOptionsOf(s?.search));
        const to = s ? sentTo(s.search) : undefined;
        if (to) setSendIndex(to);
        if (!touched.current) setSend(!!to);
      })
      .catch((e: Error) => setError(e.message));
  useEffect(() => { void load(); }, []);
  // A slave turning the schedule on for the first time sends by default: without it the
  // master never hears from it. The role can become known after the report is read.
  useEffect(() => {
    if (role === "slave" && current && !current.enabled && !touched.current) setSend(true);
  }, [role, current]);

  if (current === undefined) {
    return error ? (
      <section className="card" id="build-schedule">
        <h2>Schedule</h2>
        <p className="error">{error}</p>
      </section>
    ) : null;
  }
  if (current === null) {
    return (
      <section className="card" id="build-schedule">
        <h2>Schedule</h2>
        <p className="muted">The scheduled build report is not in this app (it ships with version 0.31 and later).</p>
      </section>
    );
  }
  const cron = toCron(when);
  // The limits matter only to a build that reads the index (Then refresh from an index).
  const importing = !!options.importIndex?.trim();
  const limitsBad = importing ? limitsProblem(limits) : "";
  // As the scheduled import does: a cron Splunk would refuse is caught before saving.
  const cronIssue = when.frequency === "custom" ? cronProblem(cron) : "";
  const clash = !!imports?.enabled && !!cron && !cronIssue && sameMinute(cron, imports.cron);
  const keepAlive = sendOpts.keepAliveDays ?? KEEP_ALIVE_DAYS;
  const sendBad = send ? relayProblem(sendOpts.relay) || (Number.isInteger(keepAlive) && keepAlive >= 1 && keepAlive <= MAX_KEEP_ALIVE ? "" : `Send again after 1 to ${MAX_KEEP_ALIVE} days.`) : "";
  const relayed = new Set((sendOpts.relay ?? "").split(",").map((x) => x.trim()).filter(Boolean));
  const setRelayed = (id: string, on: boolean) => {
    const next = new Set(relayed);
    if (on) next.add(id); else next.delete(id);
    setSendOpts({ ...sendOpts, relay: [...next].sort().join(",") || undefined });
  };
  const save = async (enabled: boolean) => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      // Turning off keeps the search and time saved before; the endpoint writes the search.
      await saveSchedule(enabled
        ? { report: "build", enabled, cron, options: { ...buildScheduleOptions(options), ...(importing ? limits : {}) }, ...(send ? { sendIndex, send: sendOpts } : {}) }
        : { report: "build", enabled });
      setMessage(enabled
        ? `Scheduled: the catalog will be built ${describe(cron)} (Splunk's clock)${send ? `, then sent to index ${sendIndex}` : ""}.`
        : "Scheduled builds are off.");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const num = (v: string, max: number) => Math.min(max, Math.max(0, Number(v) || 0));
  const notice = roleNotice(role, current, send);
  const late = current.enabled ? overdue(current.cron, lastRun, Date.now(), current.updated) : null;

  return (
    <section className="card schedule" id="build-schedule">
      <h2>Schedule</h2>
      <p>
        {current.enabled
          ? <>Builds run {describe(current.cron)}{current.nextRun ? <>; next at {nextRunLabel(current.nextRun)}</> : null}{sentTo(current.search) ? <>, and send this stack&apos;s catalog to index {sentTo(current.search)}</> : null}.</>
          : <>Builds run only when someone starts one.</>}
      </p>
      {late && (
        <p className="notice small" role="status">
          No build has finished since {new Date(late.since).toLocaleString()} (expected every {intervalWords(late.every)}). The scheduler
          may be skipping the report or not running it: look for it in Splunk&apos;s scheduler logs
          (<code>index=_internal sourcetype=scheduler savedsearch_name=&quot;{SCHEDULE_TITLE}&quot;</code>).
        </p>
      )}
      <p className="muted small">
        A scheduled build runs the parts and options selected below, as the app's own report "{SCHEDULE_TITLE}", and publishes
        like a build started here (it is not published if it is much smaller than the current catalog). Sending to a master:
        {" "}<a href="#/help#master-slave">Setting up a master and slaves</a> (Help).
      </p>
      {notice === "slaveOff" && (
        <p className="notice small">
          This Delvecat is a <strong>Slave</strong>: the master hears from it only when it sends its catalog. Turn the schedule on
          with <em>Then send</em> ticked, or send it by hand (Imports tab, Export and import).
        </p>
      )}
      {notice === "slaveNoSend" && (
        <p className="notice small">
          This Delvecat is a <strong>Slave</strong>, but the scheduled build does not send its catalog: the master never hears from
          it. Tick <em>Then send</em> and update the schedule.
        </p>
      )}
      {notice === "masterSends" && (
        <p className="notice small">
          This Delvecat is the <strong>Master</strong>: other stacks send their catalogs to it. A master does not usually send its
          own; leave <em>Then send</em> ticked only if another master imports from this one.
        </p>
      )}
      {current.enabled && current.search && !isAppSearch(current.search) && (
        <p className="notice small">
          The report&apos;s saved search is not one this page writes (it was changed outside the app). Update the schedule to
          replace it with the options selected below, or ask an admin to check it: it runs as Splunk&apos;s system user.
        </p>
      )}
      {current.canWrite ? (
        <form className="schedule-form" onSubmit={(e) => { e.preventDefault(); void save(true); }}>
          <label>How often
            <select value={when.frequency} onChange={(e) => setWhen({ ...when, frequency: e.target.value as When["frequency"], cron: when.frequency === "custom" ? when.cron : cron })}>
              <option value="daily">Every day</option>
              <option value="weekly">Every week</option>
              <option value="custom">Custom (cron)</option>
            </select>
          </label>
          {when.frequency === "weekly" && (
            <label>On
              <select value={when.day} onChange={(e) => setWhen({ ...when, day: Number(e.target.value) })}>
                {DAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}
              </select>
            </label>
          )}
          {when.frequency !== "custom" ? (
            <label>At
              {/* One time field (the browser's own picker), in Splunk's clock. */}
              <input
                type="time"
                className="time-input"
                aria-label="Time"
                value={`${String(when.hour).padStart(2, "0")}:${String(when.minute).padStart(2, "0")}`}
                onChange={(e) => {
                  const [h, m] = e.target.value.split(":");
                  setWhen({ ...when, hour: num(h, 23), minute: num(m, 59) });
                }}
              />
            </label>
          ) : (
            <label>Cron expression
              <input type="text" value={when.cron} onChange={(e) => setWhen({ ...when, cron: e.target.value })} placeholder="17 2 * * *" spellCheck={false}
                {...(cronIssue ? { "aria-invalid": true, "aria-describedby": PROBLEM_ID } : { "aria-invalid": false })} />
            </label>
          )}
          <label className="sort schedule-send">
            <input type="checkbox" checked={send} onChange={(e) => { touched.current = true; setSend(e.target.checked); }} />
            Then send this stack&apos;s catalog to index
            <input type="text" value={sendIndex} disabled={!send} aria-label="Index to send to" aria-invalid={send && !isIndexName(sendIndex)}
              onChange={(e) => setSendIndex(e.target.value.trim())} spellCheck={false} />
          </label>
          {send && (
            <p className="muted small">
              For the master to import (its Build page: Export and import, From an index, or its Scheduled import). Its own part
              only, with <code>| collect</code> as sourcetype stash, not counted against the license. The index must exist here
              and on the master&apos;s indexers, and this stack&apos;s forwarding must carry it there. Like the build, it runs as
              Splunk&apos;s system user.
            </p>
          )}
          {send && (
            <fieldset className="schedule-send-options">
              <legend className="small">How it sends</legend>
              <label className="sort small">
                <input type="checkbox" checked={!sendOpts.force} onChange={(e) => setSendOpts({ ...sendOpts, force: e.target.checked ? undefined : true })} />
                Only when the catalog changed, and at least every
                <input type="number" min={1} max={MAX_KEEP_ALIVE} value={keepAlive} disabled={!!sendOpts.force} aria-label="Days between sends of an unchanged catalog"
                  onChange={(e) => setSendOpts({ ...sendOpts, keepAliveDays: Number(e.target.value) === KEEP_ALIVE_DAYS ? undefined : Number(e.target.value) })} />
                days
              </label>
              <p className="muted small">
                A build that finds nothing changed sends nothing, so the master does not read and publish its catalog again; it
                still sends every few days, so the master sees this stack is alive (and its copies do not age out of the index).
              </p>
              {(imported?.length ?? 0) > 0 && (
                <div className="small">
                  Relay too (stacks imported here that cannot reach the master themselves):
                  {imported!.map((i) => (
                    <label key={i.id} className="sort">
                      <input type="checkbox" checked={relayed.has(i.id)} onChange={(e) => setRelayed(i.id, e.target.checked)} /> {i.name}
                    </label>
                  ))}
                  <p className="muted">The master is told where each came from, and judges its age by when its own stack sent it.</p>
                </div>
              )}
            </fieldset>
          )}
          {sendBad && <p className="error small" role="alert">{sendBad}</p>}
          {importing && <CopyLimitsFields value={limits} onChange={setLimits} />}
          {limitsBad && <p className="error small" role="alert">{limitsBad}</p>}
          {cronIssue && <p className="error small" id={PROBLEM_ID} role="alert">{cronIssue}</p>}
          {clash && (
            <p className="notice small">
              The scheduled import ({describeImport(imports!.cron)}) can start in the same minute: it would be skipped while the
              build runs, or the build would wait for it to finish writing. Choose another time.
            </p>
          )}
          <div className="schedule-actions">
            <button type="submit" className="btn" disabled={busy || !cron || !!cronIssue || (send && !isIndexName(sendIndex)) || !!blocked || !!limitsBad || !!sendBad}>{current.enabled ? "Update the schedule" : "Turn on"}</button>
            {current.enabled && <button type="button" className="btn btn-small" disabled={busy} onClick={() => void save(false)}>Turn off</button>}
            {blocked && <span className="muted small">{blocked}</span>}
          </div>
        </form>
      ) : (
        <p className="muted small">Only catalog publishers (delvecat_publisher) and admins can change the schedule.</p>
      )}
      {message && <p className="ok" role="status">{message}</p>}
      {error && <p className="error">{error}</p>}
      {(role === "slave" || send || initialLastSent) && (
        <LastSent index={sendIndex} relay={send ? sendOpts.relay : undefined} canSend={current.canWrite && isIndexName(sendIndex)} initial={initialLastSent} />
      )}
    </section>
  );
}

const SCHEDULE_TITLE = "Licoryx Delvecat - scheduled build";
