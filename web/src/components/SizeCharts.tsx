import { StackTag } from "./StackTag";
import { memo, useState } from "react";
import { dayLabel } from "../lib/health";
import { stepDay } from "../lib/chartSummary";
import type { SizeNode } from "../lib/dataSize";

const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
/** Categorical slots in fixed order; "everything else" is neutral. */
const SLOT = ["var(--viz-slot-1)", "var(--viz-slot-2)", "var(--viz-slot-3)", "var(--viz-slot-4)", "var(--viz-slot-5)"];
const colourOf = (id: string, i: number) => (id === "other" ? "var(--viz-neutral)" : SLOT[i % SLOT.length]);

/** Events a day, stacked: the largest parts and everything else, with a crosshair and the
 * day's values on hover. */
export const StackedTrend = memo(function StackedTrend({ data: given, width, height = 220, onPick }: {
  data: { start: string; days: number; series: { id: string; name: string; counts: number[] }[] };
  width: number; height?: number; onPick?: (id: string) => void;
}) {
  const [hover, setHover] = useState<number | null>(null);
  // What the arrow keys last chose, said in a polite live region (the hover box is only seen).
  const [said, setSaid] = useState("");
  const all = given;
  let data = given;
  const otherAll = all.series.find((x) => x.id === "other");
  const sumOf = (c: number[]) => c.reduce((t, v) => t + v, 0);
  const grand = sumOf(all.series.flatMap((x) => x.counts));
  // "Everything else" would flatten the parts shown when it is most of the total: left out
  // unless asked for.
  const big = !!otherAll && sumOf(otherAll.counts) > grand * 0.5;
  const [withOther, setWithOther] = useState(false);
  data = big && !withOther ? { ...all, series: all.series.filter((x) => x.id !== "other") } : all;
  const pad = { l: 48, r: 12, t: 10, b: 24 };
  const w = Math.max(200, width) - pad.l - pad.r, h = height - pad.t - pad.b;
  const n = data.days;
  const totals = Array.from({ length: n }, (_, i) => data.series.reduce((t, s) => t + s.counts[i], 0));
  const max = Math.max(1, ...totals);
  const nice = niceMax(max);
  const x = (i: number) => pad.l + (n > 1 ? (i * w) / (n - 1) : w / 2);
  const y = (v: number) => pad.t + h - (v / nice) * h;
  // Bottom to top: the largest first.
  const base = Array(n).fill(0) as number[];
  const layers = data.series.map((s) => {
    const lo = [...base];
    s.counts.forEach((c, i) => { base[i] += c; });
    const hi = [...base];
    const top = hi.map((v, i) => `${x(i)},${y(v)}`).join(" L");
    const bottom = lo.map((v, i) => `${x(i)},${y(v)}`).reverse().join(" L");
    return { s, d: `M${top} L${bottom} Z`, line: `M${top}` };
  });
  const ticks = [0, nice / 2, nice];
  const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(w / 80))));
  const label = `Events a day, ${dayLabel(data.start, 0)} to ${dayLabel(data.start, n - 1)}: ${data.series.map((s) => `${s.name} ${compact.format(s.counts.reduce((t, c) => t + c, 0) / n)} a day on average`).join("; ")}. Left and right arrow keys step through the days`;
  const dayText = (i: number) => `${dayLabel(data.start, i)}${i === n - 1 ? " (latest day, may be partial)" : ""}: ${[...data.series].reverse().map((s) => `${s.name} ${compact.format(s.counts[i])}`).join(", ")}; total ${compact.format(totals[i])}`;
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") { setHover(null); setSaid(""); return; }
    const to = stepDay(e.key, hover, n);
    if (to === undefined) return;
    e.preventDefault();
    setHover(to);
    setSaid(dayText(to));
  };
  return (
    <div className="size-trend">
      <ul className="size-trend-legend small" aria-label="Series">
        {data.series.map((s, i) => (
          <li key={s.id}>
            <span className="size-key" style={{ background: colourOf(s.id, i) }} aria-hidden="true" />
            {onPick && s.id !== "other" ? <button type="button" className="link-btn" onClick={() => onPick(s.id)}>{s.name}</button> : s.name}
          </li>
        ))}
      </ul>
      {big && (
        <p className="small muted">
          {withOther ? "Everything else is most of the total, so the parts above are thin. " : `Everything else (${compact.format(sumOf(otherAll!.counts) / all.days)} a day, ${Math.round((sumOf(otherAll!.counts) / grand) * 100)}% of the total) is left out so the largest parts can be compared. `}
          <button type="button" className="link-btn" onClick={() => setWithOther(!withOther)}>{withOther ? "Leave it out" : "Show it"}</button>
        </p>
      )}
      <div className="size-trend-plot">
        <svg width={w + pad.l + pad.r} height={height} role="img" aria-label={label} tabIndex={0} className="size-trend-svg"
          onKeyDown={onKey} onBlur={() => setHover(null)}
          onMouseMove={(e) => {
            const r = e.currentTarget.getBoundingClientRect();
            const i = n > 1 ? Math.round(((e.clientX - r.left - pad.l) / w) * (n - 1)) : 0;
            setHover(i >= 0 && i < n ? i : null);
          }}
          onMouseLeave={() => setHover(null)}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={pad.l} x2={pad.l + w} y1={y(t)} y2={y(t)} className={t === 0 ? "size-axis" : "size-grid"} />
              <text x={pad.l - 6} y={y(t) + 4} className="size-tick" textAnchor="end">{compact.format(t)}</text>
            </g>
          ))}
          {Array.from({ length: n }, (_, i) => i).filter((i) => (i % every === 0 && n - 1 - i >= every / 2) || i === n - 1).map((i) => (
            <text key={i} x={x(i)} y={height - 6} className="size-tick" textAnchor={i === 0 ? "start" : i === n - 1 ? "end" : "middle"}>{dayLabel(data.start, i).slice(5)}</text>
          ))}
          {layers.map((l, i) => (
            <g key={l.s.id}>
              <path d={l.d} fill={colourOf(l.s.id, i)} className="size-area" />
              <path d={l.line} stroke={colourOf(l.s.id, i)} className="size-area-line" />
            </g>
          ))}
          {hover !== null && <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={pad.t + h} className="size-cross" />}
        </svg>
        {hover !== null && (
          <div className="size-tip" style={{ left: Math.min(x(hover) + 10, w + pad.l - 200), top: 8 }}>
            <strong>{dayLabel(data.start, hover)}{hover === n - 1 ? " (latest day, may be partial)" : ""}</strong>
            {[...data.series].map((s, i) => ({ s, i })).reverse().map(({ s, i }) => (
              <div key={s.id} className="size-tip-row"><span className="size-key" style={{ background: colourOf(s.id, i) }} aria-hidden="true" />{s.name}<span className="num">{compact.format(s.counts[hover])}</span></div>
            ))}
            <div className="size-tip-row"><span />Total<span className="num">{compact.format(totals[hover])}</span></div>
          </div>
        )}
      </div>
      <p className="visually-hidden" aria-live="polite">{said}</p>
      {/* Every day's values, for keyboard and screen-reader use and to copy (as the Sankey has). */}
      <details className="topo-flow-table size-trend-table">
        <summary className="small">As a table</summary>
        <div className="table-wrap">
          <table className="mini-table">
            <caption className="visually-hidden">Events a day by part</caption>
            <thead><tr><th scope="col">Day</th>{data.series.map((s) => <th key={s.id} scope="col" className="num">{s.name}</th>)}<th scope="col" className="num">Total</th></tr></thead>
            <tbody>{totals.map((t, i) => (
              <tr key={i}><th scope="row">{dayLabel(data.start, i)}</th>{data.series.map((s) => <td key={s.id} className="num">{s.counts[i].toLocaleString()}</td>)}<td className="num">{t.toLocaleString()}</td></tr>
            ))}</tbody>
          </table>
        </div>
      </details>
    </div>
  );
});

function niceMax(v: number): number {
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

/** Indexes closest to their size cap: one bar each, the cap at 100% and a mark at 90%. */
export const CapBars = memo(function CapBars({ nodes, onPick, selected }: { nodes: SizeNode[]; onPick: (n: SizeNode) => void; selected?: string }) {
  const max = Math.max(1, ...nodes.map((n) => n.index!.full!));
  const scale = (v: number) => `${(Math.min(v, max) / max) * 100}%`;
  return (
    <ol className="size-bars" aria-label="Share of size cap used">
      {nodes.map((n) => {
        const f = n.index!.full!;
        return (
          <li key={n.id} className={selected === n.id ? "selected" : ""}>
            <span className="name-cell"><button type="button" className="link-btn size-bar-name" onClick={() => onPick(n)} title={n.name}>{n.name}</button><StackTag instance={n.entity?.instance} /></span>
            <span className="size-bar-track" aria-hidden="true">
              <span className={`size-bar-fill ${f >= 0.9 ? "hot" : ""}`} style={{ width: scale(f) }} />
              <span className="size-bar-mark" style={{ left: scale(0.9) }} />
              {max > 1 && <span className="size-bar-mark cap" style={{ left: scale(1) }} />}
            </span>
            <span className="num small">{Math.round(f * 100).toLocaleString()}%</span>
          </li>
        );
      })}
    </ol>
  );
});
