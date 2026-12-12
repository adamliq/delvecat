import { seriesOfDays } from "../lib/health";
import { Sparkline } from "./Sparkline";

/** Splunk's relative time ("-30d") in words ("the last 30 days"). */
export const fmtWindow = (w: string) => {
  const m = /^-(\d+)([dhm])$/.exec(w);
  if (!m) return w;
  const unit = { d: "day", h: "hour", m: "minute" }[m[2] as "d" | "h" | "m"];
  return `the last ${m[1]} ${unit}${m[1] === "1" ? "" : "s"}`;
};
export const fmtBytes = (n: number) =>
  n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.round(n / 1e3)} KB`;

/** Indexer acknowledgement, from HEC's counters (Splunk records no acknowledgement times). */
export const ackText = (queries = 0, acked = 0, waited = 0) =>
  `${waited.toLocaleString()} requests waited for acknowledgement, ${acked.toLocaleString()} acknowledged; ${queries.toLocaleString()} ack status queries`;

export interface Sender { ip: string; count: number; last?: string | null }
/** The addresses that sent rejected requests, busiest first ("10.0.0.5 (42)"). */
export const sendersText = (s: Sender[]) => s.map((x) => `${x.ip} (${x.count.toLocaleString()})`).join(", ");

export interface HecInfo {
  enabled?: boolean; port?: number; ssl?: boolean; invalidTokenRequests?: number; usageWindow?: string;
  rejectionWindow?: string; invalidTokenSenders?: Sender[];
  totals?: Record<string, number>; daily?: unknown;
  queue?: { maxSizeKb?: number | null; peakKb?: number | null; peakEvents?: number | null; blockedSamples?: number; samples?: number; insertionFailures?: number; window?: string };
  dedicatedIoThreads?: number; maxThreads?: number; maxSockets?: number; ackIdleCleanup?: boolean; backpressure?: string; maxEventSize?: string | number;
}

/** HEC on or off, its port and whether it uses SSL ("on, port 8088"). */
export const hecStatusText = (h: HecInfo) =>
  h.enabled === false ? "off" : `on${h.port ? `, port ${h.port}` : ""}${h.ssl === false ? " (no SSL)" : ""}`;

/** What HEC's counters say, as label and text: totals, problems, acknowledgement, queue,
 * settings and the addresses that sent invalid tokens. */
export function hecFacts(h: HecInfo): [string, string][] {
  const t = h.totals;
  const q = h.queue;
  const n = (v?: number | null) => (v ?? 0).toLocaleString();
  const facts: [string, string][] = [];
  const inUsage = h.usageWindow ? ` in ${fmtWindow(h.usageWindow)}` : "";
  if (t) {
    facts.push(["Received", `${n(t.events)} events, ${fmtBytes(t.bytes ?? 0)} in ${n(t.requests)} requests${inUsage}${t.servers > 1 ? ` on ${t.servers} servers` : ""}`]);
    if (t.bytesIndexed) facts.push(["Indexed", fmtBytes(t.bytesIndexed)]);
    const errs = (t.errors ?? 0) + (t.parserErrors ?? 0);
    const refused = [
      errs && `${n(errs)} with errors`,
      t.authFailures && `${n(t.authFailures)} failed authentication`,
      t.toDisabled && `${n(t.toDisabled)} to a disabled token`,
      t.incorrectUrl && `${n(t.incorrectUrl)} to a wrong URL`,
      t.oversized && `${n(t.oversized)} oversized events`,
    ].filter(Boolean);
    if (refused.length) facts.push(["Problems", refused.join("; ")]);
    if (t.ackQueries || t.acked || t.waitingAck) {
      facts.push(["Acknowledgement", ackText(t.ackQueries, t.acked, t.waitingAck)]);
    }
  }
  if (q) {
    const blocked = q.blockedSamples ? `blocked in ${n(q.blockedSamples)} of ${n(q.samples)} samples` : "never blocked";
    facts.push([
      "Queue",
      `${q.maxSizeKb != null ? `capacity ${n(q.maxSizeKb)} KB, ` : ""}peak ${q.peakKb != null ? `${n(q.peakKb)} KB / ` : ""}${n(q.peakEvents)} events; ${blocked}` +
        `${q.insertionFailures ? `; ${n(q.insertionFailures)} events could not be queued` : ""}${q.window ? ` (${fmtWindow(q.window)})` : ""}`,
    ]);
  }
  const threads = [
    h.dedicatedIoThreads != null && `${h.dedicatedIoThreads} I/O threads`,
    h.maxThreads != null && `max threads ${h.maxThreads || "auto"}`,
    h.maxSockets != null && `max sockets ${h.maxSockets || "auto"}`,
    h.ackIdleCleanup != null && `ack idle cleanup ${h.ackIdleCleanup ? "on" : "off"}`,
    h.maxEventSize != null && `max JSON event ${typeof h.maxEventSize === "number" ? fmtBytes(h.maxEventSize) : h.maxEventSize}`,
    h.backpressure && `back-pressure ${h.backpressure}`,
  ].filter(Boolean);
  if (threads.length) facts.push(["Settings", threads.join(", ")]);
  if (h.invalidTokenSenders?.length) facts.push([`Invalid-token senders${h.rejectionWindow ? ` (${fmtWindow(h.rejectionWindow)})` : ""}`, sendersText(h.invalidTokenSenders)]);
  return facts;
}

/** HTTP Event Collector on an instance: on or off, port, requests with invalid tokens, and
 * (in a fold) its totals, a day at a time, its queue and its thread settings. */
export function HecSummary({ hec }: { hec: unknown }) {
  if (!hec || typeof hec !== "object") return null;
  const h = hec as HecInfo;
  const invalid = h.invalidTokenRequests ?? 0;
  const daily = seriesOfDays(h.daily, "events");
  const q = h.queue;
  const facts = hecFacts(h);
  // Toned as the Blocked queues finding and the server panel grade it: 1% of samples or more.
  const blockedQueue = Boolean(q && ((q.samples && (q.blockedSamples ?? 0) / q.samples >= 0.01) || (q.insertionFailures ?? 0) > 0));
  return (
    <div className="small hec-summary">
      <p>
        HTTP Event Collector:{" "}
        {h.enabled === false ? (
          <span className="status-label status-critical">✕ off</span>
        ) : (
          <>on{h.port ? `, port ${h.port}` : ""}{h.ssl === false ? " (no SSL)" : ""}</>
        )}
        {invalid > 0 && (
          <span className="hec-flag"><span className="status-label status-warning">! {invalid.toLocaleString()} requests with an invalid token</span></span>
        )}
        {blockedQueue && <span className="hec-flag"><span className="status-label status-warning">! queue blocked</span></span>}
      </p>
      {(facts.length > 0 || daily) && (
        <details className="card-details">
          <summary>HEC traffic</summary>
          <dl className="facts">
            {daily && (<div className="fact-pair"><dt>Events a day</dt><dd><Sparkline series={daily} width={140} label="HEC events per day" valueNote="last day" average /></dd></div>)}
            {facts.map(([k, v]) => <div key={k} className="fact-pair"><dt>{k}</dt><dd>{v}</dd></div>)}
          </dl>
        </details>
      )}
    </div>
  );
}
