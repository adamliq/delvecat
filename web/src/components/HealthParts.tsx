import { Link } from "react-router-dom";
import { useEffect, useRef, useState } from "react";
import { CopyStatus, useCopy } from "./CopyButton";
import { LazyDetails } from "./LazyDetails";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { ackLabel, type Ack, type AckState } from "../lib/acks";
import { announce } from "../lib/announce";
import { checkTitle } from "../lib/findings";
import { remedy, searchLink, type CheckCount, type Item } from "../lib/healthView";
import { safeHref } from "../lib/safeHref";
import { trendPositions } from "../lib/trend";
import "./HealthParts.css";

type Point = NonNullable<CatalogBundle["healthHistory"]>[number];

const shortDate = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short" });
/** Axis labels: dates, with the time when every build is on the same day (or the two ends
 * would read the same). */
const axisLabel = (iso: string, sameDay: boolean) =>
  sameDay ? `${shortDate(iso)}, ${new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}` : shortDate(iso);

/** Objects with critical and with warning findings per build: two lines, one axis. */
export function HealthTrend({ history }: { history: Point[] }) {
  const [hover, setHover] = useState<number | null>(null);
  // Drawn at the width it is shown at, so its text stays its size on a phone (a fixed
  // viewBox scaled down to 320px made it 7px).
  const box = useRef<HTMLDivElement>(null);
  const [shown, setShown] = useState(640);
  useEffect(() => {
    const el = box.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => setShown(Math.round(e.contentRect.width) || 640));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const width = Math.max(280, Math.min(720, shown));
  const height = 150;
  const pad = { l: 36, r: width < 420 ? 72 : 84, t: 10, b: 22 };
  const plotW = width - pad.l - pad.r;
  const plotH = height - pad.t - pad.b;
  const n = history.length;
  const top = Math.max(1, ...history.map((h) => Math.max(h.critical, h.warning)));
  const nice = [1, 2, 5, 10].map((m) => m * 10 ** Math.floor(Math.log10(top))).find((m) => m >= top) ?? top;
  // By time, not per build (R-49): builds that ran close together sit close together.
  const at = trendPositions(history);
  const x = (i: number) => pad.l + at[i] * plotW;
  const y = (v: number) => pad.t + plotH - (v / nice) * plotH;
  const line = (k: "critical" | "warning") => history.map((h, i) => `${i ? "L" : "M"}${x(i)},${y(h[k])}`).join(" ");
  const last = history[n - 1];
  const sameDay = shortDate(history[0].at) === shortDate(last.at);
  const onMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const px = ((e.clientX - box.left) / box.width) * width;
    const f = (px - pad.l) / plotW;
    let best = 0;
    for (let i = 1; i < n; i++) if (Math.abs(at[i] - f) < Math.abs(at[best] - f)) best = i;
    setHover(best);
  };
  return (
    <figure className="health-trend">
      <figcaption>
        <strong>Objects with findings, at each build</strong>{" "}
        <span className="legend-item"><span className="legend-swatch sw-critical" aria-hidden="true" /> critical</span>{" "}
        <span className="legend-item"><span className="legend-swatch sw-warning" aria-hidden="true" /> warning</span>
      </figcaption>
      <div className="sql-chart-plot" ref={box}>
        <svg viewBox={`0 0 ${width} ${height}`} width="100%" role="img" onMouseMove={onMove} onMouseLeave={() => setHover(null)}
          aria-label={`Health over ${n} builds: now ${last.critical} critical and ${last.warning} warning`}>
          {[0, nice / 2, nice].map((t) => (
            <g key={t}>
              <line x1={pad.l} x2={pad.l + plotW} y1={y(t)} y2={y(t)} className="chart-grid" />
              <text x={pad.l - 6} y={y(t)} className="chart-axis" textAnchor="end" dominantBaseline="middle">{t.toLocaleString()}</text>
            </g>
          ))}
          <text x={pad.l} y={height - 6} className="chart-axis">{axisLabel(history[0].at, sameDay)}</text>
          <text x={pad.l + plotW} y={height - 6} className="chart-axis" textAnchor="end">{axisLabel(last.at, sameDay)}</text>
          <path d={line("warning")} className="trend-line trend-warning" />
          <path d={line("critical")} className="trend-line trend-critical" />
          {n <= 60 && history.map((h, i) => (
            <g key={i} aria-hidden="true">
              <circle cx={x(i)} cy={y(h.warning)} r={2.5} className="trend-dot small trend-warning" />
              <circle cx={x(i)} cy={y(h.critical)} r={2.5} className="trend-dot small trend-critical" />
            </g>
          ))}
          <text x={x(n - 1) + 8} y={y(last.critical)} className="chart-label" dominantBaseline="middle">{last.critical} critical</text>
          <text x={x(n - 1) + 8} y={y(last.warning) + (Math.abs(y(last.warning) - y(last.critical)) < 12 ? 12 : 0)} className="chart-label" dominantBaseline="middle">{last.warning} warning</text>
          {hover !== null && (
            <g>
              <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={pad.t + plotH} className="chart-crosshair" />
              <circle cx={x(hover)} cy={y(history[hover].warning)} r={4.5} className="trend-dot trend-warning" />
              <circle cx={x(hover)} cy={y(history[hover].critical)} r={4.5} className="trend-dot trend-critical" />
            </g>
          )}
        </svg>
        {hover !== null && (
          <div className="chart-tip" style={{ left: `${(x(hover) / width) * 100}%`, right: "auto", top: 0 }}>
            <strong>{new Date(history[hover].at).toLocaleString()}</strong>: {history[hover].critical} critical, {history[hover].warning} warning
            {history[hover].findings !== undefined && <> · {history[hover].findings} findings</>}
          </div>
        )}
      </div>
      {/* The points as a table, for reading the trend without a mouse (screen readers). */}
      {/* A table sizes to its content whatever its width, so the hiding goes on a wrapper. */}
      <div className="visually-hidden">
        <table>
          <caption>Objects with findings at each build</caption>
          <thead>
            <tr><th scope="col">Build</th><th scope="col">Critical</th><th scope="col">Warning</th>{history.some((h) => h.findings !== undefined) && <th scope="col">Findings</th>}</tr>
          </thead>
          <tbody>
            {history.map((h, i) => (
              <tr key={i}>
                <th scope="row">{new Date(h.at).toLocaleString()}</th>
                <td>{h.critical.toLocaleString()}</td>
                <td>{h.warning.toLocaleString()}</td>
                {history.some((p) => p.findings !== undefined) && <td>{h.findings?.toLocaleString() ?? ""}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </figure>
  );
}

/** Findings per check as bars (critical, then warning); click one to filter to it. */
const BARS = 8;

export function CheckBars({ counts, selected, onSelect }: { counts: CheckCount[]; selected?: string; onSelect: (check: string | undefined) => void }) {
  const [all, setAll] = useState(false);
  const max = Math.max(1, ...counts.map((c) => c.critical + c.warning));
  const shown = all || counts.length <= BARS + 2 ? counts : counts.slice(0, BARS).concat(counts.filter((c, i) => i >= BARS && c.check === selected));
  return (
    <div className="check-bars" role="group" aria-label="Findings by check">
      {shown.map((c) => {
        const total = c.critical + c.warning;
        const active = selected === c.check;
        return (
          <button key={c.check} type="button" className={`check-bar${active ? " active" : ""}`} aria-pressed={active}
            onClick={() => onSelect(active ? undefined : c.check)}
            title={`${checkTitle(c.check)}: ${c.critical} critical, ${c.warning} warning. Click to ${active ? "show all" : "show only these"}.`}>
            <span className="check-bar-label">{checkTitle(c.check)}</span>
            {/* The count follows the end of its bar. */}
            <span className="check-bar-track">
              {c.critical > 0 && <span className="check-bar-seg seg-critical" style={{ width: `calc((100% - 4em) * ${c.critical / max})` }} />}
              {c.warning > 0 && <span className="check-bar-seg seg-warning" style={{ width: `calc((100% - 4em) * ${c.warning / max})` }} />}
              <span className="check-bar-num">{total.toLocaleString()}</span>
            </span>
          </button>
        );
      })}
      {counts.length > BARS + 2 && (
        <button type="button" className="link-btn small check-bars-more" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${counts.length} checks`}
        </button>
      )}
    </div>
  );
}

/** Why it matters, what to do, and a search to look into it (built when opened). */
export function RemedyBox({ item, webUrl, inSplunk, prefix }: { item: Item; webUrl?: string; inSplunk: boolean; prefix: string }) {
  if (!remedy(item.check)) return null;
  return (
    <LazyDetails className="remedy" summary="How to fix">
      {() => <RemedyBody item={item} webUrl={webUrl} inSplunk={inSplunk} prefix={prefix} />}
    </LazyDetails>
  );
}

function RemedyBody({ item, webUrl, inSplunk, prefix }: { item: Item; webUrl?: string; inSplunk: boolean; prefix: string }) {
  const r = remedy(item.check)!;
  const { copied, copy, status } = useCopy(2000);
  const spl = r.spl?.(item.entity);
  const page = r.page?.(item.entity);
  const link = spl ? searchLink(spl, webUrl, inSplunk, prefix) : undefined;
  return (
    <>
      <p><strong>Why it matters.</strong> {r.why}</p>
      <p><strong>What to do.</strong> {r.fixFor?.(item.entity) ?? r.fix}</p>
      {page && <p><Link to={page[0]}>{page[1]}</Link></p>}
      {spl && (
        <div className="remedy-spl">
          <code>{spl}</code>
          <div>
            {link && <a className="btn btn-small" href={link} target="_blank" rel="noreferrer" title={webUrl ? `Opens the search on ${hostOf(webUrl)}` : undefined}>Open in Splunk search</a>}{" "}
            <button type="button" className="btn btn-small" onClick={() => void copy(spl, "Copy this search")}>{copied ? "Copied" : "Copy search"}</button>
            <CopyStatus text={status} />
          </div>
        </div>
      )}
    </>
  );
}

/** Accept or snooze a finding in one click (with an optional note), or undo it. */
export function AckControl({ item, canWrite, onSave, onRemove, compact }: {
  item: Item;
  canWrite: boolean;
  /** Behind an "Acknowledge" disclosure (long lists such as Findings). */
  compact?: boolean;
  onSave: (state: AckState, days: number | undefined, note: string) => Promise<void>;
  onRemove: (ack: Ack) => Promise<void>;
}) {
  const [noting, setNoting] = useState(false);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // What was just done here, for the announcement and to put focus on what comes next.
  const [done, setDone] = useState<"saved" | "undone" | null>(null);
  const undoRef = useRef<HTMLButtonElement>(null);
  const acceptRef = useRef<HTMLButtonElement>(null);
  // Focus moves once, after an action here, to the button that undoes it (or redoes it) as
  // soon as that button is there; later changes of the acknowledgement leave focus alone.
  const focusNext = useRef<"saved" | "undone" | null>(null);
  useEffect(() => {
    const target = focusNext.current === "saved" ? undoRef.current : focusNext.current === "undone" ? acceptRef.current : null;
    if (!target) return;
    focusNext.current = null;
    target.focus();
  });
  const act = async (fn: () => Promise<void>, after: "saved" | "undone") => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      focusNext.current = after;
      setDone(after);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const what = `${checkTitle(item.check)} on ${item.entity.displayName ?? item.entity.name}`;
  // Said through the page's one live region (lib/announce) once the change has landed.
  const said = done === "saved" && item.ack ? `${ackLabel(item.ack)}: ${what}` : done === "undone" && !item.ack ? `Open again: ${what}` : "";
  useEffect(() => { if (said) announce(said); }, [said]);
  if (item.ack) {
    const state = (
      <div className={`ack-state${item.handled ? "" : " ack-lapsed"}${done === "saved" ? " ack-just" : ""}`}>
        <span className={done === "saved" ? "small" : "muted small"}>{ackLabel(item.ack)}{item.ack.note ? `: ${item.ack.note}` : ""}{!item.handled && item.ack.state === "accepted" ? " (it has got worse since)" : ""}</span>
        {canWrite && <button ref={undoRef} type="button" className="link-btn small" disabled={busy} onClick={() => void act(() => onRemove(item.ack!), "undone")}>Undo</button>}
        {error && <div className="error small">{error}</div>}
      </div>
    );
    return state;
  }
  if (!canWrite) return null;
  const save = (days?: number) => void act(() => onSave(days ? "snoozed" : "accepted", days, note.trim()), "saved");
  const buttons = (
    <div className="ack-form" role="group" aria-label="Acknowledge this finding">
      {/* The note first: written, then saved with the choice that follows it. */}
      {noting ? (
        <input type="text" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Note, saved with the choice below"
          aria-label="Note" maxLength={300} autoFocus />
      ) : (
        <button type="button" className="link-btn small" onClick={() => setNoting(true)}>Add note…</button>
      )}
      <button ref={acceptRef} type="button" className="btn btn-small" disabled={busy} onClick={() => save()}
        title="Known and not being fixed: hidden until it gets worse">Accept finding</button>
      <button type="button" className="btn btn-small" disabled={busy} onClick={() => save(7)}
        title="Hidden for 7 days, or until it gets worse">Snooze 7 days</button>
      <button type="button" className="btn btn-small" disabled={busy} onClick={() => save(30)}
        title="Hidden for 30 days, or until it gets worse">Snooze 30 days</button>
      {error && <div className="error small">{error}</div>}
    </div>
  );
  return <>{compact ? <details className="ack-compact" open={done === "undone" || undefined}><summary>Acknowledge</summary>{buttons}</details> : buttons}</>;
}

export function NewBadge() {
  return <span className="badge badge-new" title="Not in the previous build">new</span>;
}

/** The host a link goes to, for its title (where the search text is sent). */
export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

/** The instance's Splunk Web, for search links. */
export function webUrlOf(bundle: CatalogBundle, e: Entity): string | undefined {
  // Through safeHref as every other catalog-sourced link: an imported catalog's webUrl is
  // another stack's word, and it gets the search text.
  return safeHref(bundle.instances.find((i) => i.id === e.instance)?.webUrl);
}
