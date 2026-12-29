import { useState } from "react";
import type { DailySeries } from "../lib/health";
import { dayLabel } from "../lib/health";
import { seriesDays, seriesSummary } from "../lib/chartSummary";

/** Daily counts: one series, 2px line, hover a day for its value, latest value labelled.
 * One hover area for the whole chart (not one per day): tables show hundreds of these. */
export function Sparkline({ series, width = 160, height = 36, label, unit = "events", showUnit = false, limit, limitLabel = "limit", valueNote, average = false, listDays = false }: {
  series: DailySeries; width?: number; height?: number; label?: string; unit?: string;
  /** Put the unit after the value shown beside the line. */
  showUnit?: boolean;
  /** A level to mark with a dashed line (a quota), in the series' unit. */
  limit?: number; limitLabel?: string;
  /** Says what the number beside the line is ("last day"), where an average sits nearby. */
  valueNote?: string;
  /** Also show the average of the last 7 days (how event counts a day are given elsewhere). */
  average?: boolean;
  /** Also read out every day's value (where one chart stands alone, not a row of many). */
  listDays?: boolean;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const { counts, start } = series;
  const max = Math.max(1, ...counts, limit ?? 0);
  const pad = 3;
  const step = counts.length > 1 ? (width - pad * 2) / (counts.length - 1) : 0;
  const y = (v: number) => height - pad - (v / max) * (height - pad * 2);
  const points = counts.map((v, i) => `${pad + i * step},${y(v)}`).join(" ");
  const last = counts[counts.length - 1];
  const week = counts.slice(-7);
  const avg = week.reduce((a, b) => a + b, 0) / (week.length || 1);
  const tip = (i: number) => `${dayLabel(start, i)}: ${counts[i].toLocaleString()} ${unit}${i === counts.length - 1 ? " (the latest day: it may be partial)" : ""}`;
  return (
    <span className="spark">
      <svg width={width} height={height} role="img"
        // A summary, not every day: a table row of these read as hundreds of dates and digits.
        aria-label={`${label ?? "Daily events"}: ${seriesSummary(counts, start, unit)}${limit !== undefined ? `; ${limitLabel} ${limit.toLocaleString()} ${unit}` : ""}${listDays ? `. Each day: ${seriesDays(counts, start)}` : ""}`}
        onMouseMove={(e) => {
          const box = e.currentTarget.getBoundingClientRect();
          const i = step ? Math.round((e.clientX - box.left - pad) / step) : 0;
          setHover(Math.max(0, Math.min(counts.length - 1, i)));
        }}
        onMouseLeave={() => setHover(null)}>
        <line x1={pad} x2={width - pad} y1={height - pad} y2={height - pad} className="spark-base" />
        {limit !== undefined && <line x1={pad} x2={width - pad} y1={y(limit)} y2={y(limit)} className="spark-limit"><title>{`${limitLabel}: ${limit.toLocaleString()} ${unit}`}</title></line>}
        <polyline points={points} className="spark-line" />
        <circle cx={pad + (counts.length - 1) * step} cy={y(last)} r={3} className="spark-dot" />
        {hover !== null && (
          <g>
            <line x1={pad + hover * step} x2={pad + hover * step} y1={0} y2={height} className="spark-base" />
            <circle cx={pad + hover * step} cy={y(counts[hover])} r={3} className="spark-dot" />
          </g>
        )}
        <rect x={0} y={0} width={width} height={height} className="spark-hit"><title>{hover !== null ? tip(hover) : tip(counts.length - 1)}</title></rect>
      </svg>
      <span className="spark-value">{(hover !== null ? counts[hover] : last).toLocaleString()}{showUnit ? ` ${unit}` : ""}{valueNote && hover === null ? <span className="muted small"> {valueNote}</span> : null}{average && hover === null ? <span className="muted small"> · {Math.round(avg).toLocaleString()} a day ({week.length}-day average)</span> : null}</span>
    </span>
  );
}
