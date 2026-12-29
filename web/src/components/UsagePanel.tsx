import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { dailySeries, seriesOfDays } from "../lib/health";
import { ackText, fmtBytes, fmtWindow, sendersText, type Sender } from "./HecSummary";
import { alertSeries, problemSeries } from "../lib/healthSeries";
import { usagePercentile } from "../lib/insights";
import { pluralTypeLabel } from "../lib/labels";
import { Meter } from "./Meter";
import { durationText, windowDays } from "../lib/searchCost";
import { StatusLabel } from "./StatusLabel";
import { Sparkline } from "./Sparkline";

const fmtDate = (s?: string) => (s ? new Date(s).toLocaleString() : "—");

/** Kinds of client calling the REST API, from their user agent (the agent is not kept). */
const API_CLIENTS: Record<string, string> = { script: "scripts and tools", browser: "browsers", splunk: "Splunk", unknown: "unknown clients" };

export function UsagePanel({ entity }: { entity: Entity }) {
  const { catalog } = useCatalog();
  const u = entity.usage;
  const h = entity.health;
  const percentile = usagePercentile(catalog, entity);
  const series = dailySeries(entity);
  const problems = problemSeries(entity);
  const fires = alertSeries(entity);
  const s = u?.scheduler as Record<string, number | string | null> | undefined;
  const facts: [string, string][] = [];
  if (u?.runs) facts.push(["Runs", `${u.runs.toLocaleString()} by ${u.users ?? "?"} user(s)`]);
  if (u?.views) facts.push(["Views", `${u.views.toLocaleString()} by ${u.viewers ?? "?"} user(s)`]);
  if (u?.panelSearchRuns) facts.push(["Panel searches", u.panelSearchRuns.toLocaleString()]);
  if (u?.searches) facts.push(["Searches run", u.searches.toLocaleString()]);
  if (u?.adhocSearches) facts.push(["Referenced by ad-hoc searches", u.adhocSearches.toLocaleString()]);
  // Search time a day from _audit: an ad-hoc search's own, a dashboard's panels', an app's
  // ad-hoc and panel searches' (never by user). Saved searches show theirs on Data size.
  const rt = u as { runtimeSecs?: number | null; panelRuntimeSecs?: number; adhocRuntimeSecs?: number; runtimeWindow?: string } | undefined;
  const perDay = (secs: number) => `${durationText(secs / windowDays(rt?.runtimeWindow))} a day`;
  if (entity.type === "adhocSearch" && typeof rt?.runtimeSecs === "number" && rt.runtimeSecs > 0) facts.push(["Search time", perDay(rt.runtimeSecs)]);
  if (typeof rt?.panelRuntimeSecs === "number" && rt.panelRuntimeSecs > 0) facts.push(["Panel search time", perDay(rt.panelRuntimeSecs)]);
  if (typeof rt?.adhocRuntimeSecs === "number" && rt.adhocRuntimeSecs > 0) facts.push(["Ad-hoc and panel search time", perDay(rt.adhocRuntimeSecs)]);
  // HTTP Event Collector tokens (inputs of kind "http"): what they received, and what was refused.
  const hec = u as Record<string, unknown> | undefined;
  if (typeof hec?.hecEvents === "number") {
    const bytes = Number(hec.hecBytes ?? 0);
    facts.push([
      "Events received",
      `${hec.hecEvents.toLocaleString()} (${fmtBytes(bytes)})${hec.hecWindow ? ` in ${fmtWindow(String(hec.hecWindow))}` : ""}`,
    ]);
  }
  if (typeof hec?.hecEvents === "number") {
    const n = (k: string) => Number(hec[k] ?? 0);
    if (n("hecRequests")) facts.push(["Requests", n("hecRequests").toLocaleString()]);
    if (n("hecBytesIndexed")) facts.push(["Indexed", fmtBytes(n("hecBytesIndexed"))]);
    if (n("hecAckQueries") || n("hecAcked") || n("hecWaitingAck")) {
      facts.push(["Acknowledgement", ackText(n("hecAckQueries"), n("hecAcked"), n("hecWaitingAck"))]);
    }
    const problems = [
      n("hecErrors") && `${n("hecErrors").toLocaleString()} with errors`,
      n("hecRequestsToDisabled") && `${n("hecRequestsToDisabled").toLocaleString()} while disabled`,
      n("hecOversizedEvents") && `${n("hecOversizedEvents").toLocaleString()} oversized events`,
    ].filter(Boolean);
    if (problems.length) facts.push(["Problems", problems.join("; ")]);
  }
  const hecDaily = seriesOfDays(hec?.hecDaily, "events");
  const rejections = (hec?.hecRejections as { reason: string; index?: string; count: number }[] | undefined) ?? [];
  if (rejections.length) {
    facts.push([
      "Rejected requests",
      rejections.map((r) => `${r.count.toLocaleString()} × ${r.reason}${r.index ? ` (index ${r.index})` : ""}`).join("; "),
    ]);
  }
  const senders = (hec?.hecRejectedSenders as Sender[] | null | undefined) ?? [];
  if (senders.length) facts.push(["Rejected from", sendersText(senders)]);
  // REST endpoints: calls to splunkd's API (counts only; never who called).
  if (typeof hec?.apiCalls === "number") {
    const clients = Object.entries((hec.apiClients as Record<string, number> | undefined) ?? {})
      .sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n.toLocaleString()} from ${API_CLIENTS[k] ?? k}`).join(", ");
    facts.push([
      "API calls",
      `${hec.apiCalls.toLocaleString()}${hec.apiWindow ? ` in ${fmtWindow(String(hec.apiWindow))}` : ""}${clients ? ` (${clients})` : ""}`,
    ]);
    const writes = Number(hec.apiWrites ?? 0), failures = Number(hec.apiFailures ?? 0);
    if (writes || failures) facts.push(["Of which", [writes && `${writes.toLocaleString()} changed something (POST, PUT, DELETE)`, failures && `${failures.toLocaleString()} failed`].filter(Boolean).join("; ")]);
  }
  // Alerts and detections: how often they triggered, not just ran.
  if (typeof hec?.alertFires === "number") {
    const fires = hec.alertFires;
    const window = hec.alertWindow ? ` in ${fmtWindow(String(hec.alertWindow))}` : "";
    const suppressed = Number(hec.alertsSuppressed ?? 0);
    facts.push([
      "Fired",
      (fires ? `${fires.toLocaleString()} time${fires === 1 ? "" : "s"}${window}` : `Never${window}`) +
        (suppressed ? ` (${suppressed.toLocaleString()} more suppressed by throttling)` : ""),
    ]);
    if (hec.lastFired) facts.push(["Last fired", fmtDate(String(hec.lastFired))]);
  }
  // Authentication tokens: lifetime and use, from their metadata.
  if (entity.type === "authToken") {
    const p = (entity.properties ?? {}) as Record<string, unknown>;
    facts.push(["Token for", String(p.user ?? "—")]);
    facts.push(["Issued", `${fmtDate(p.issuedAt as string | undefined)}${p.issuedBy ? ` by ${p.issuedBy}` : ""}`]);
    facts.push(["Expires", p.neverExpires ? "Never" : fmtDate(p.expiresAt as string | undefined)]);
    facts.push(["Last used", p.lastUsed ? fmtDate(String(p.lastUsed)) : "Never"]);
  }
  if (u?.lastUsed) facts.push([typeof hec?.hecEvents === "number" ? "Last event" : "Last used", fmtDate(u.lastUsed)]);
  const popularity = percentile !== undefined && (
    <Meter value={percentile} max={100} name="Usage percentile"
      label={<>used more than {percentile}% of {pluralTypeLabel(entity.type).toLowerCase()} <a href="#/insights" className="small">insights</a></>} />
  );
  if (s?.total) {
    facts.push(["Scheduler", `${s.success ?? 0} succeeded, ${s.skipped ?? 0} skipped, ${s.failed ?? 0} failed of ${s.total} (${s.window})`]);
    if (s.avgRuntimeSecs != null) facts.push(["Run time", `avg ${Number(s.avgRuntimeSecs).toFixed(1)}s, max ${Number(s.maxRuntimeSecs ?? 0).toFixed(1)}s`]);
  }
  if (!h && !facts.length && !series && !hecDaily && !u?.unused) return null;
  return (
    <section>
      <h2>Usage and health</h2>
      {h ? (
        <ul className="plain-list">
          {h.checks.map((c) => <li key={c.check}><StatusLabel status={c.status} /> {c.message}</li>)}
        </ul>
      ) : <p><StatusLabel status="ok" /> <span className="muted small">No problems found.</span></p>}
      {u?.unused && <p><span className="status-label status-warning">! Unused</span> {u.reason}{u.builtin && <span className="muted small"> (Splunk built-in)</span>}</p>}
      {(facts.length > 0 || series || hecDaily) && (
        <dl className="facts">
          {series && (<><dt>Daily events</dt><dd><Sparkline series={series} width={220} label={`Daily events for ${entity.name}`} valueNote="last day" average listDays /></dd></>)}
          {hecDaily && (<><dt>HEC events a day</dt><dd><Sparkline series={hecDaily} width={220} label={`HEC events per day for ${entity.name}`} valueNote="last day" average /></dd></>)}
          {problems && (<><dt>Skipped or failed runs a day</dt><dd><Sparkline series={problems} width={220} unit="skipped or failed runs" label={`Skipped or failed runs per day for ${entity.name}`} /></dd></>)}
          {fires && (<><dt>Alerts fired a day</dt><dd><Sparkline series={fires} width={220} unit="alerts fired" label={`Alerts fired per day for ${entity.name}`} /></dd></>)}
          {facts.map(([k, v]) => <div key={k} className="fact-pair"><dt>{k}</dt><dd>{v}</dd></div>)}
          {popularity && <div className="fact-pair"><dt>Popularity</dt><dd>{popularity}</dd></div>}
        </dl>
      )}
    </section>
  );
}
