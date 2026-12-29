import type { ReactNode } from "react";
import { Link } from "react-router-dom";

/**
 * One way to show a count across the app (R-41): the number (with "out of" and a unit when
 * there is one), what it counts, an optional note or trend, severity said in words and an
 * icon as well as colour, and, when it leads somewhere, a link or a button (marked with ›;
 * a tile without one is a plain figure). A value still being worked out shows "…".
 */
export type Severity = "critical" | "warning";

export interface StatTileProps {
  /** The figure; undefined while it is being worked out. */
  value: ReactNode | undefined;
  /** "out of": shown smaller, after the value ("4 / 19"). */
  of?: ReactNode;
  /** A unit after the value ("MB", "% "). */
  unit?: ReactNode;
  label: ReactNode;
  /** A line under the label: what it is measured over, or where it leads. */
  note?: ReactNode;
  /** Values over the last builds, oldest first, drawn as a small line. */
  trend?: number[];
  severity?: Severity;
  /** Say the severity in a word ("critical") as well as the icon; off for compact tiles. */
  severityWord?: boolean;
  to?: string;
  onClick?: () => void;
  /** The tile's filter is the one applied (a button tile). */
  active?: boolean;
  title?: string;
  className?: string;
}

const ICON: Record<Severity, string> = { critical: "✕", warning: "!" };

export function StatTile({ value, of, unit, label, note, trend, severity, severityWord = true, to, onClick, active, title, className }: StatTileProps) {
  const pending = value === undefined;
  const cls = ["tile", "stat-tile", severity ? `tile-${severity}` : "", to || onClick ? "stat-action" : "static", pending ? "stat-pending" : "", active ? "active" : "", onClick ? "tile-btn" : "", className ?? ""]
    .filter(Boolean).join(" ");
  const body = (
    <>
      <span className="tile-num">
        {pending ? "…" : value}
        {unit !== undefined && !pending && <span className="tile-den"> {unit}</span>}
        {of !== undefined && !pending && <span className="tile-den"> / {of}</span>}
        {severity && !pending && (
          <span className={`stat-sev stat-sev-${severity}${severityWord ? " worded" : ""}`}>
            <span aria-hidden="true">{ICON[severity]}</span><span className={severityWord ? undefined : "visually-hidden"}> {severity[0].toUpperCase() + severity.slice(1)}</span>
          </span>
        )}
      </span>
      <span className="tile-label">{label}</span>
      {(note || (trend && trend.length > 1)) && (
        <span className="stat-note">
          <span>{note}</span>
          {trend && trend.length > 1 && <MiniTrend values={trend} label={`over the last ${trend.length} builds`} severity={severity} />}
        </span>
      )}
    </>
  );
  if (to) return <Link to={to} className={cls} title={title}>{body}</Link>;
  if (onClick) return <button type="button" className={cls} title={title} aria-pressed={active} onClick={onClick}>{body}</button>;
  // A link or button gives its title to screen readers as a description; a plain figure does
  // not, so its title follows as hidden text.
  return <div className={cls} title={title}>{body}{title && <span className="visually-hidden"> ({title})</span>}</div>;
}

/** A row of tiles that wraps evenly; ``compact`` for many small counts (object types). */
export function StatTiles({ children, compact, label, className }: { children: ReactNode; compact?: boolean; label?: string; className?: string }) {
  return <div ref={balanceTiles} className={`tiles${compact ? " tiles-compact" : ""}${className ? ` ${className}` : ""}`} role={label ? "group" : undefined} aria-label={label}>{children}</div>;
}

/** Spreads tiles evenly over the rows they need, so 9 tiles that fit 7 a row come out 5 + 4,
 * not 7 + 2 with a stray pair. A ref callback for a tile grid: sets --cols on it; the CSS keeps
 * each tile's minimum width (--tile-min) and falls back to auto-fill without script. */
export function balanceTiles(el: HTMLDivElement | null): (() => void) | undefined {
  if (!el || typeof ResizeObserver === "undefined") return undefined;
  const fit = () => {
    const n = el.children.length;
    const css = getComputedStyle(el);
    const min = parseFloat(css.getPropertyValue("--tile-min")) || 170;
    const gap = parseFloat(css.columnGap) || 12;
    const fits = Math.max(1, Math.floor((el.clientWidth + gap) / (min + gap)));
    const cols = n <= fits ? fits : Math.ceil(n / Math.ceil(n / fits));
    if (el.style.getPropertyValue("--cols") !== String(cols)) el.style.setProperty("--cols", String(cols));
  };
  fit();
  const ro = new ResizeObserver(fit);
  ro.observe(el);
  const mo = new MutationObserver(fit);
  mo.observe(el, { childList: true });
  return () => { ro.disconnect(); mo.disconnect(); };
}

/** A tiny trend line over builds (no axes: the tile's number is the latest value). */
export function MiniTrend({ values, label, severity }: { values: number[]; label: string; severity?: Severity }) {
  const w = 80, h = 22, max = Math.max(1, ...values), step = (w - 4) / (values.length - 1);
  const pts = values.map((v, i) => `${2 + i * step},${h - 2 - (v / max) * (h - 4)}`).join(" ");
  return (
    <svg className={`mini-trend${severity ? ` ${severity}` : ""}`} width={w} height={h} role="img" aria-label={`${label}: ${values.join(", ")}`}>
      <polyline points={pts} />
    </svg>
  );
}
