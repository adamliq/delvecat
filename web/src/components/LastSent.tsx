import { useEffect, useRef, useState } from "react";
import { jobState, startSearch } from "../lib/splunkBuild";
import { isIndexName } from "../lib/transfer";
import { checkMaster, masterWords, readLastSent, sendNowSearch, verifySent, type LastSent as Sent, type SentCheck } from "../lib/sending";

const POLL_MS = 2000;
const POLL_LIMIT_MS = 30 * 60 * 1000;
const when = (iso?: string) => (iso ? new Date(iso).toLocaleString() : "");
const mb = (n?: number) => (n === undefined ? "" : `${(n / 1_000_000).toLocaleString(undefined, { maximumFractionDigits: 1 })} MB`);

/** What the check of the index says, in words. */
export function verifyWords(v: SentCheck): { text: string; ok: boolean } {
  if (!v.found) return { text: `Not in index ${v.index} (yet): it may still be on its way, the index may not be searchable here, or collect did not write it. Look again in a few minutes.`, ok: false };
  const h = v.hosts.find((x) => x.complete) ?? v.hosts[0];
  if (v.complete) return { text: `In index ${v.index}, whole (${h.parts} of ${h.parts} parts, from host ${h.host || "?"}).`, ok: true };
  return { text: `In index ${v.index}, but only ${h.received} of ${h.parts} parts so far (host ${h.host || "?"}): look again in a few minutes; if it stays so, parts are being cut or dropped on the way.`, ok: false };
}

/** Where a Send now search stands: still running, done, or why it did not send (a job that
 * failed says so even with no message: collect may not have written the copy noted). */
export function sendOutcome(job: { isDone: boolean; isFailed: boolean; messages: string[] } | null | undefined, sid: string): "running" | "done" | { error: string } {
  if (job === undefined) return "running";
  if (job === null) return "done";
  const noted = " The copy may be noted as sent all the same: use Verify it is in the index.";
  if (job.messages.length && (job.isDone || job.isFailed)) return { error: `${job.messages.join("; ").replace(/\.$/, "")}.${noted}` };
  if (job.isFailed) return { error: `The send failed: see search ${sid} in Splunk's Jobs.${noted}` };
  return job.isDone ? "done" : "running";
}

/**
 * What this stack sent last (a slave, or a relay), whether that copy is in the index, and what
 * the master's scheduled import last said of it; and Send now, which sends this stack's catalog
 * as you with | delvecatexport | collect (always, changed or not).
 */
export function LastSent({ index, relay, canSend, initial }: {
  /** The index Send now writes to. */
  index: string;
  /** Imported stacks Send now relays too (ids, comma-separated). */
  relay?: string;
  canSend: boolean;
  /** What it starts with before Splunk answers (tests). */
  initial?: Sent | null;
}) {
  const [last, setLast] = useState<Sent | null | undefined>(initial);
  const [busy, setBusy] = useState<"verify" | "send" | "master" | null>(null);
  const [checked, setChecked] = useState<{ text: string; ok: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [masterOpen, setMasterOpen] = useState(false);
  const [url, setUrl] = useState("");
  const [token, setToken] = useState("");
  const [verify, setVerify] = useState(true);
  const live = useRef(true);
  useEffect(() => () => { live.current = false; }, []);
  const load = () => readLastSent().then((s) => { if (live.current) setLast(s); return s; }).catch((e: Error) => { if (live.current) setError(e.message); return undefined; });
  // Once, on mount: a test (or a page) that gave what was sent last needs no read.
  useEffect(() => { if (initial === undefined) void load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const run = async (what: "verify" | "send" | "master", go: () => Promise<void>) => {
    setBusy(what);
    setError(null);
    setChecked(null);
    try {
      await go();
    } catch (e) {
      if (live.current) setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (live.current) setBusy(null);
    }
  };
  const doVerify = () => run("verify", async () => {
    const v = await verifySent();
    if (live.current) setChecked(verifyWords(v));
  });
  const doSend = () => run("send", async () => {
    const sid = await startSearch(sendNowSearch(index, relay), "the send");
    const until = Date.now() + POLL_LIMIT_MS;
    for (;;) {
      await new Promise((r) => setTimeout(r, POLL_MS));
      if (!live.current) return;
      const outcome = sendOutcome(await jobState(sid).catch(() => undefined), sid);
      if (typeof outcome === "object") {
        await load();
        throw new Error(outcome.error);
      }
      if (outcome === "done") break;
      if (Date.now() > until) throw new Error(`Could not follow the send (search ${sid}): see it in Splunk's Jobs.`);
    }
    await load();
    if (live.current) setChecked({ text: `Sent to index ${index}. Verify in a minute or two, once it is indexed.`, ok: true });
  });
  const doMaster = () => run("master", async () => {
    try {
      const view = await checkMaster(url.trim(), token, verify);
      if (live.current) setChecked(masterWords(view, last ?? null));
    } finally {
      // Used for this one request: not kept in the page either.
      if (live.current) setToken("");
    }
  });

  return (
    <div className="last-sent">
      <h3>Sent last</h3>
      {last === undefined ? null : last === null ? (
        <p className="muted small">Nothing sent from this stack is noted yet (builds and Send now note what they send).</p>
      ) : (
        <p className="small">
          Copy <code>{last.generation}</code> sent {when(last.sentAt)}{last.index ? <> to index <code>{last.index}</code></> : null}
          {last.parts !== undefined && <>, {last.parts.toLocaleString()} part{last.parts === 1 ? "" : "s"}</>}{last.bytes !== undefined && <> ({mb(last.bytes)})</>}
          {last.how === "export" ? <>, by Send now{last.by ? <> ({last.by})</> : null}</> : last.by ? <>, by {last.by}</> : null}.
          {last.relay?.length ? <> Relayed: {last.relay.join(", ")}.</> : null}
          {last.unchangedAt && (
            <span className="muted"> The last build ({when(last.unchangedAt)}) found nothing changed and sent nothing{(last.unchangedRuns ?? 0) > 1 ? ` (${last.unchangedRuns} builds in a row)` : ""}: the master holds this copy.</span>
          )}
        </p>
      )}
      <div className="schedule-actions">
        {last && last.index && <button type="button" className="btn btn-small" disabled={busy !== null} onClick={() => void doVerify()}>{busy === "verify" ? "Looking…" : "Verify it is in the index"}</button>}
        {canSend && <button type="button" className="btn btn-small" disabled={busy !== null || !isIndexName(index)} onClick={() => void doSend()}>{busy === "send" ? "Sending…" : `Send now to ${index}`}</button>}
        {last && <button type="button" className="link-btn small" aria-expanded={masterOpen} onClick={() => setMasterOpen(!masterOpen)}>Check with the master</button>}
      </div>
      {masterOpen && last && (
        <form className="schedule-form" onSubmit={(e) => { e.preventDefault(); void doMaster(); }}>
          <label>Master&apos;s management address
            <input type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://master.example.com:8089" spellCheck={false} />
          </label>
          <label>Token (an account there with delvecat_user)
            <input type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" />
          </label>
          <label className="sort"><input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} /> Verify its certificate</label>
          <button type="submit" className="btn btn-small" disabled={busy !== null || !url.trim() || !token}>{busy === "master" ? "Asking…" : "Ask the master"}</button>
          <p className="muted small">Reads only the master&apos;s last scheduled import record. The token is used for this request and not kept, here or in Splunk.</p>
        </form>
      )}
      {checked && <p className={checked.ok ? "ok small" : "notice small"} role="status">{checked.text}</p>}
      {error && <p className="error small">{error}</p>}
    </div>
  );
}
