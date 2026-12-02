import { useEffect, useState } from "react";
import { DAYS, describe, fromCron, readSchedule, saveSchedule, toCron, type Schedule, type When } from "../lib/schedule";
import { DEFAULT_EXCHANGE_INDEX, isIndexName, sendSearch } from "../lib/transfer";

/** The index a scheduled search sends the catalog to (``send=true | collect index=``). */
export const sentTo = (search: string): string | undefined => / send=true \| collect index=([A-Za-z0-9_][A-Za-z0-9_-]*)\s*$/.exec(search)?.[1];

/** When the next scheduled run is: in the viewer's time when it reads as a date, else as Splunk gave it. */
export function nextRunLabel(nextRun: string): string {
  const d = new Date(nextRun);
  return Number.isNaN(d.getTime()) ? nextRun : d.toLocaleString();
}

/** Build on a schedule: the app's own scheduled report of | delvecatbuild, with the parts
 * and options chosen above (not saved while ``blocked`` says why not). */
export function SchedulePanel({ search, blocked }: { search: string; blocked?: string }) {
  // undefined while loading (or when it could not be read); null when the report is not in the app.
  const [current, setCurrent] = useState<Schedule | null | undefined>(undefined);
  const [when, setWhen] = useState<When>(fromCron("17 2 * * *"));
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Send this stack's catalog to an index after each scheduled build (to a main stack).
  const [send, setSend] = useState(false);
  const [sendIndex, setSendIndex] = useState(DEFAULT_EXCHANGE_INDEX);

  // A failure to read it keeps what is shown (the form, after a save) and says why.
  const load = () =>
    readSchedule()
      .then((s) => {
        setCurrent(s);
        if (s?.cron) setWhen(fromCron(s.cron));
        const to = s ? sentTo(s.search) : undefined;
        setSend(!!to);
        if (to) setSendIndex(to);
      })
      .catch((e: Error) => setError(e.message));
  useEffect(() => { void load(); }, []);

  if (current === undefined) {
    return error ? (
      <section className="card">
        <h2>Schedule</h2>
        <p className="error">{error}</p>
      </section>
    ) : null;
  }
  if (current === null) {
    return (
      <section className="card">
        <h2>Schedule</h2>
        <p className="muted">The scheduled build report is not in this app (it ships with version 0.31 and later).</p>
      </section>
    );
  }
  const cron = toCron(when);
  const save = async (enabled: boolean) => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      // Turning off while the options above cannot be built keeps the search saved before.
      const saved = !enabled && blocked ? current.search : send ? sendSearch(sendIndex, search) : search;
      await saveSchedule({ enabled, cron, search: saved });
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

  return (
    <section className="card schedule">
      <h2>Schedule</h2>
      <p>
        {current.enabled
          ? <>Builds run {describe(current.cron)}{current.nextRun ? <>; next at {nextRunLabel(current.nextRun)}</> : null}{sentTo(current.search) ? <>, and send this stack&apos;s catalog to index {sentTo(current.search)}</> : null}.</>
          : <>Builds run only when someone starts one.</>}
      </p>
      <p className="muted small">
        A scheduled build runs the parts and options selected below, as the app's own report "{SCHEDULE_TITLE}", and publishes
        like a build started here (it is not published if it is much smaller than the current catalog).
      </p>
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
              <input type="text" value={when.cron} onChange={(e) => setWhen({ ...when, cron: e.target.value })} placeholder="17 2 * * *" />
            </label>
          )}
          <label className="sort schedule-send">
            <input type="checkbox" checked={send} onChange={(e) => setSend(e.target.checked)} />
            Then send this stack&apos;s catalog to index
            <input type="text" value={sendIndex} disabled={!send} aria-label="Index to send to" aria-invalid={send && !isIndexName(sendIndex)}
              onChange={(e) => setSendIndex(e.target.value.trim())} spellCheck={false} />
          </label>
          {send && (
            <p className="muted small">
              For a main stack to import (its Build page: Export and import, From an index). Its own part only, with{" "}
              <code>| collect</code> as sourcetype stash, not counted against the license. The index must exist here and on the
              main stack&apos;s indexers, and this stack&apos;s forwarding must carry it there. Like the build, it runs as
              Splunk&apos;s system user.
            </p>
          )}
          <div className="schedule-actions">
            <button type="submit" className="btn" disabled={busy || !cron || (send && !isIndexName(sendIndex)) || !!blocked}>{current.enabled ? "Update the schedule" : "Turn on"}</button>
            {current.enabled && <button type="button" className="btn btn-small" disabled={busy} onClick={() => void save(false)}>Turn off</button>}
            {blocked && <span className="muted small">{blocked}</span>}
          </div>
        </form>
      ) : (
        <p className="muted small">Only catalog publishers (delvecat_publisher) and admins can change the schedule.</p>
      )}
      {message && <p className="ok" role="status">{message}</p>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}

const SCHEDULE_TITLE = "Licoryx Delvecat - scheduled build";
