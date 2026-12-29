import { StackTag } from "./StackTag";
import { memo, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { useUrlText } from "../lib/urlText";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import { observed } from "../lib/servers";
import type { FlowIndex } from "../lib/dataFlow";
import {
  FULL_STEPS, MEASURES, findNode, findInTree, fullStep, lowerName, matchesIn, warmNames, partsOf, mbText, sizeTree, squarify, stackedSeries, summarize, topWithOther, valueText,
  type Measure, type SizeNode, type Tile,
} from "../lib/dataSize";
import { entityPath } from "../lib/routes";
import { workingDetectionsFed } from "../lib/detectionValue";
import { Sparkline } from "./Sparkline";
import { CapBars, StackedTrend } from "./SizeCharts";
import { StatTile, StatTiles } from "./StatTile";
import { cutAtWord } from "../lib/cutText";

const HEAD = 18; // the header strip of a tile holding smaller tiles

const pct = (v: number) => (v > 0 && v < 0.001 ? "under 0.1%" : `${v >= 0.995 ? Math.round(v * 100).toLocaleString() : (v * 100).toFixed(v < 0.1 ? 1 : 0)}%`);
const days = (d: number) => (d >= 730 ? `${(d / 365).toFixed(1)} years` : d >= 1.5 ? `${Math.round(d).toLocaleString()} days` : ((h) => `${h} hour${h === 1 ? "" : "s"}`)(Math.max(1, Math.round(d * 24))));
const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });

export type ColourBy = "cap" | "read" | "detect";
/** How many detections that can fire read a tile's index or sourcetype (the Detections colour). */
type FedOf = (id: string) => number;

/** Tile fill and ink: by how full its index is, by whether anyone reads it, or by whether
 * detections read it; a stack or "other" is neutral. */
const tone = (n: SizeNode, by: ColourBy, fed?: FedOf) => {
  if (n.kind === "other") return "size-other";
  if (n.kind !== "index" && n.kind !== "sourcetype") return "size-none";
  if (by === "detect") return n.index?.internal || !n.entity || !fed ? "size-none" : fed(n.entity.id) ? "size-read" : "size-unread";
  if (by === "read") return n.index?.internal ? "size-none" : n.unread ? "size-unread" : "size-read";
  const s = fullStep(n.index);
  return s === undefined ? "size-none" : `size-${s}`;
};
const ink = (cls: string) => cls.replace("size-", "size-ink-");

/** How big the data is: a treemap of stacks, indexes and sourcetypes, by one measure, with
 * totals, the trend of events a day, the indexes nearest their cap and those the cap cuts short. */
export function DataSizeView({ catalog, flows, focus, setFocus, measure, setMeasure, internal, setInternal }: {
  catalog: Catalog; flows: FlowIndex[];
  focus?: string; setFocus: (id: string | undefined) => void;
  measure: Measure; setMeasure: (m: Measure) => void;
  internal: boolean; setInternal: (on: boolean) => void;
}) {
  const [colourBy, setColourBy] = useState<ColourBy>("cap");
  // Detections that can fire, per index or sourcetype id: found once per catalog, when first asked.
  const fedOf = useCallback((id: string) => workingDetectionsFed(catalog, id), [catalog]);
  const [mark, setMark] = useUrlText("find"); // in the address: Back and a shared link keep it
  // Ranked bars or the map: bars by default when one part holds nearly everything (the map
  // would be one block), until the reader picks.
  const [rankedPick, setRanked] = useState<boolean | undefined>();
  const [selected, setSelected] = useState<string | undefined>();
  // The tooltip keeps its own state: hovering redraws it alone, not the page.
  const tip = useRef<(h: Hover | undefined) => void>(() => {});
  const setHover = (h: Hover | undefined) => tip.current(h);
  const wrap = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(900);
  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(280, Math.floor(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const view = useRef<HTMLDivElement>(null);
  const [VW, setVW] = useState(1200);
  useEffect(() => {
    const el = view.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setVW(Math.floor(e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const H = W < 600 ? 380 : 500;

  const root = useMemo(() => sizeTree(catalog, measure, { internal, flows }), [catalog, measure, internal, flows]);
  // Totals count every index, also those with nothing by this measure.
  const whole = useMemo(() => sizeTree(catalog, "disk", { internal, flows, keepEmpty: true }), [catalog, internal, flows]);
  const path = (focus && findNode(root, focus)) || [root];
  const here = path[path.length - 1];
  const kids = partsOf(here);
  const tiles = useMemo(() => squarify(kids, 0, 0, W, H), [kids, W, H]);
  const sel = (selected && findNode(root, selected)?.at(-1)) || here;
  // An unknown measure reads as the first (disk), not a crash.
  const about = MEASURES.find((m) => m.id === measure) ?? MEASURES[0];
  const anyEstimate = kids.some((k) => k.kind === "sourcetype");
  const scope = (here.kind === "root" ? whole : findNode(whole, here.id)?.at(-1)) ?? here;
  const sum = useMemo(() => summarize(scope), [scope]);
  const trend = useMemo(() => stackedSeries(kids, 5), [kids]);
  const capRank = useMemo(() => {
    const ix: SizeNode[] = [];
    const walk = (n: SizeNode) => { if (n.kind === "index") ix.push(n); else n.children?.forEach(walk); };
    walk(scope);
    // One bar per index: a copy seen from another stack on the same cluster is the same index.
    const seen = new Set<string>();
    return ix.filter((n) => n.index?.full !== undefined && n.index.full > 0).sort((a, b) => b.index!.full! - a.index!.full!)
      .filter((n) => { const k = n.shared ?? n.id; if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 10);
  }, [scope]);
  // Typing stays quick: the map catches up with the box.
  const q = useDeferredValue(mark.trim().toLowerCase());
  // Tiles holding a match (by its own name or anything under it), worked out once per search.
  const lit = useMemo(() => {
    if (!q) return undefined;
    const hit = matchesIn(root, q);
    // A "smaller" tile holds a match when any of its parts does.
    const has = new Set<string>();
    for (const k of kids) if (hit.has(k.id) || (k.kind === "other" && k.children!.some((c) => hit.has(c.id)))) has.add(k.id);
    return has;
  }, [q, kids, root]);
  // The names for finding, made while nothing else is happening.
  useEffect(() => {
    const w = window as Window & { requestIdleCallback?: (f: () => void) => number; cancelIdleCallback?: (h: number) => void };
    if (w.requestIdleCallback) { const h = w.requestIdleCallback(() => warmNames(root)); return () => w.cancelIdleCallback?.(h); }
    const t = setTimeout(() => warmNames(root), 500);
    return () => clearTimeout(t);
  }, [root]);
  const stackName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const found = useMemo(() => (q.length >= 2 ? findInTree(root, q, 8) : []), [q, root]);
  // Handlers kept the same between renders, so hovering redraws only the tooltip.
  const latest = useRef({ setFocus, here });
  latest.current = { setFocus, here };
  const zoom = useCallback((n: SizeNode) => {
    setSelected(n.id);
    if (n.children?.length) { latest.current.setFocus(n.id); setHover(undefined); }
  }, []);
  const onHover = useCallback((n: SizeNode | undefined, x: number, y: number) => tip.current(n ? { n, x, y } : undefined), []);
  const goTo = (id: string) => {
    const p = findNode(root, id);
    if (!p) return;
    const n = p[p.length - 1];
    if (n.children?.length) zoom(n);
    else { const parent = p[p.length - 2]; if (parent && parent.id !== here.id) setFocus(parent.id === "root" ? undefined : parent.id); setSelected(n.id); }
  };
  // What the license pools of these stacks used a day (average of the last 7 days), so the
  // per-index figure can be read against it: often only part of the pool's use is broken
  // down by index. Stacks sharing a pool report the same series: counted once.
  const pool = useMemo(() => {
    // A stack's pool, from its servers' license view: stacks showing the same quota and use
    // today share one pool (one license manager), whatever their own series say.
    const poolOf = new Map<string, { key: string; quota: number }>();
    for (const e of catalog.ofType("instance")) {
      const o = observed(e), q = Number(o.licenseQuotaMB);
      if (q > 0 && !poolOf.has(e.instance)) poolOf.set(e.instance, { key: `${q}|${o.licenseUsedMB ?? ""}`, quota: q });
    }
    const pools = new Map<string, { mb: number; quota: number }>();
    for (const i of catalog.bundle.instances) {
      const d = (i.properties as Record<string, unknown> | undefined)?.licenseDaily as { counts?: number[] } | undefined;
      const last = d?.counts?.slice(-7);
      if (!last?.length) continue;
      const p = poolOf.get(i.id);
      const key = p?.key ?? last.join(",");
      const avg = last.reduce((a, b) => a + b, 0) / last.length;
      const had = pools.get(key);
      pools.set(key, { mb: Math.max(had?.mb ?? 0, avg), quota: p?.quota ?? 0 });
    }
    let mb = 0, quota = 0;
    for (const p of pools.values()) { mb += p.mb; quota += p.quota; }
    const stacks = pools.size;
    return stacks ? { mb, stacks, quota: quota || undefined } : undefined;
  }, [catalog]);
  const listed = here.children ?? [];
  // Shares are of what the parts add up to. At Everything that is more than the total shown
  // when stacks share a cluster (the total counts it once, each stack keeps its own copy), so
  // shares of the total would add up to over 100%.
  const shareBase = here.kind === "root" ? listed.reduce((t, c) => t + c.value, 0) : here.value;
  // One part nearly the whole: the map shows little else, so say so and offer bars.
  const biggest = kids.reduce<SizeNode | undefined>((b, k) => (!b || k.value > b.value ? k : b), undefined);
  const skewed = !!biggest && shareBase > 0 && biggest.value / shareBase > SKEW;
  const ranked = rankedPick ?? skewed;
  const tiny = (here.children ?? []).filter((c) => c.value > 0 && c.value / (shareBase || 1) < 0.001).length;

  return (
    <div className="size-view" ref={view}>
      <StatTiles className="size-stats" label="Totals">
        <Stat label="On disk" value={mbText(sum.diskMB)} note={`${sum.indexes.toLocaleString()} ${sum.indexes === 1 ? "index" : "indexes"}${sum.sharedCopies ? `; ${sum.sharedCopies.toLocaleString()} seen from two stacks on one cluster counted once` : ""}`} />
        {pool ? (
          <Stat label={`License pool${pool.stacks > 1 ? "s" : ""} a day`}
            value={pool.quota ? `${mbText(pool.mb)} of ${mbText(pool.quota)}` : mbText(pool.mb)}
            warn={!!pool.quota && pool.mb >= pool.quota * 0.9}
            note={`${pool.quota ? `${Math.round((pool.mb / pool.quota) * 100)}% of the quota, ` : ""}7-day average; ${sum.licenceMBPerDay ? `${mbText(sum.licenceMBPerDay)} of it is split by index here (the rest is from other indexes or not split)` : "not split by index"}`} />
        ) : (
          <Stat label="License a day" value={sum.licenceMBPerDay ? mbText(sum.licenceMBPerDay) : "not counted"} note="per index, as license_usage.log counts it" />
        )}
        <Stat label="Events a day" value={compact.format(Math.round(sum.perDay))} note="average of the last 7 days" />
        <Stat label="Nearly full" value={sum.nearlyFull.length.toLocaleString()} note="90% or more of the size cap" warn={sum.nearlyFull.length > 0}
          action={sum.nearlyFull.length ? () => { setColourBy("cap"); goTo(sum.nearlyFull[0].id); } : undefined} />
        <Stat label="Held, nobody reads" value={mbText(sum.unreadMB)} note={`${sum.unread.length.toLocaleString()} ${sum.unread.length === 1 ? "index" : "indexes"}`} warn={sum.unreadMB > 0}
          action={sum.unread.length ? () => setColourBy("read") : undefined} />
      </StatTiles>

      <div className="topo-toolbar size-toolbar">
        <div className="seg" role="group" aria-label="Size by">
          {MEASURES.map((m) => (
            <button key={m.id} type="button" aria-pressed={measure === m.id} className={measure === m.id ? "active" : ""} onClick={() => setMeasure(m.id)} title={m.about}>{m.label}</button>
          ))}
        </div>
        <div className="seg" role="group" aria-label="Colour by">
          <button type="button" aria-pressed={colourBy === "cap"} className={colourBy === "cap" ? "active" : ""} onClick={() => setColourBy("cap")}>Cap used</button>
          <button type="button" aria-pressed={colourBy === "read"} className={colourBy === "read" ? "active" : ""} onClick={() => setColourBy("read")}>Read or not</button>
          <button type="button" aria-pressed={colourBy === "detect"} className={colourBy === "detect" ? "active" : ""} onClick={() => setColourBy("detect")} title="Whether a detection that can fire reads the data">Detections fed</button>
        </div>
        <span className="size-find">
          <input type="search" className="size-mark" placeholder="Find or highlight…" value={mark} onChange={(e) => setMark(e.target.value)} aria-label="Find an index or sourcetype, and highlight the tiles holding it" />
          <span className="visually-hidden" role="status">{mark.trim() ? `${found.length} match${found.length === 1 ? "" : "es"}` : ""}</span>
          {found.length > 0 && (
            <ul className="bloom-matches size-found" aria-label="Go to">
              {found.map((n) => (
                <li key={n.id}><button type="button" onClick={() => { goTo(n.id); setMark(""); }}>{n.name} <span className="muted small">{n.kind === "sourcetype" ? `sourcetype in ${n.index && n.id.split(">")[0].split(":").slice(2).join(":")}` : n.kind}{n.kind !== "stack" && n.entity ? ` · ${stackName(n.entity.instance)}` : ""}</span></button></li>
              ))}
            </ul>
          )}
        </span>
        <label className="small"><input type="checkbox" checked={internal} onChange={(e) => setInternal(e.target.checked)} /> Include internal indexes</label>
      </div>
      <div className="size-legend small" role="group" aria-label={colourBy === "cap" ? "Colour: share of the size cap used" : colourBy === "detect" ? "Colour: whether detections read it" : "Colour: whether anyone reads the index"}>
        {colourBy === "cap" ? (
          <>
            <span className="muted">Share of size cap used:</span>
            {FULL_STEPS.map((s, i) => <span key={s} className="bloom-legend-item"><span className={`size-swatch size-${i}`} aria-hidden="true" />{s}</span>)}
          </>
        ) : colourBy === "detect" ? (
          <>
            <span className="bloom-legend-item"><span className="size-swatch size-read" aria-hidden="true" />feeds a detection that can fire</span>
            <span className="bloom-legend-item"><span className="size-swatch size-unread" aria-hidden="true" />feeds no working detection</span>
          </>
        ) : (
          <>
            <span className="bloom-legend-item"><span className="size-swatch size-read" aria-hidden="true" />read by a search, dashboard or other</span>
            <span className="bloom-legend-item"><span className="size-swatch size-unread" aria-hidden="true" />nobody reads it</span>
          </>
        )}
        <span className="bloom-legend-item"><span className="size-swatch size-none" aria-hidden="true" />{colourBy === "cap" ? "no cap, or a stack" : "internal, or a stack"}</span>
      </div>
      <p className="muted small">{about.about} {anyEstimate && measure !== "daily" ? "A sourcetype's part of an index is estimated from its share of the index's events." : ""}</p>
      <nav aria-label="Where you are" className="size-crumbs">
        {path.map((n, i) => {
          // A long run of "smaller" groups: its first and last, and how many between.
          const run = n.kind === "other" && path[i - 1]?.kind === "other" && path[i + 1]?.kind === "other";
          if (run) {
            const prevRun = path[i - 2]?.kind === "other";
            if (prevRun) return null;
            let k = i; while (path[k + 1]?.kind === "other") k++;
            return <span key={n.id} className="muted small"> › … {(k - i).toLocaleString()} more smaller groups …</span>;
          }
          return (
          <span key={n.id}>
            {i > 0 && <span aria-hidden="true"> › </span>}
            {i < path.length - 1
              ? <button type="button" className="link-btn" onClick={() => { setFocus(n.id === "root" ? undefined : n.id); setSelected(undefined); }}>{n.name}</button>
              : <strong aria-current="location">{n.name}</strong>}
          </span>
          );
        })}
        <span className="muted small"> · {valueText(here.value, measure)}{sum.sharedCopies ? ` (${sum.sharedCopies.toLocaleString()} ${sum.sharedCopies === 1 ? "copy" : "copies"} on a shared cluster counted once)` : ""}</span>
      </nav>

      {!kids.length ? (
        <p className="muted">Nothing to show by {about.label.toLowerCase()}{internal ? "" : " (internal indexes are left out)"}. The build counts it where it can search the indexers&apos; <code>_internal</code> data and read index settings.</p>
      ) : (
        <div className="bloom-body">
          <div ref={wrap} className="size-map" onMouseLeave={() => setHover(undefined)}>
            {(skewed || ranked) && (
              <p className="size-skew small" role="note">
                {skewed && <><strong>{biggest!.name}</strong> holds {pct(biggest!.value / shareBase)} of this, so the map would be one block{ranked ? ": ranked bars instead" : ""}. </>}
                <button type="button" className="link-btn" aria-pressed={ranked} onClick={() => setRanked(!ranked)}>{ranked ? "Show the map" : "Show ranked bars (log scale)"}</button>
              </p>
            )}
            {ranked ? <RankedBars parts={here.children ?? []} total={shareBase} measure={measure} onPick={zoom} selected={sel.id} /> : <>
            <svg className="size-svg" width={W} height={H} viewBox={`0 0 ${W} ${H}`} role="group" aria-label={`${here.name}: ${kids.length} parts by ${about.label.toLowerCase()}`}>
              {tiles.map((t) => <TileView key={t.node.id} t={t} measure={measure} total={shareBase} selected={sel.id === t.node.id}
                by={colourBy} fed={colourBy === "detect" ? fedOf : undefined} dim={!!lit && !lit.has(t.node.id)} q={q}
                onPick={zoom} onHover={onHover} />)}
            </svg>
            {tiny > 0 && <p className="muted small size-tiny">{tiny.toLocaleString()} more {tiny === 1 ? "part is" : "parts are"} under 0.1% each, too small to see here{skewed ? "" : <>: <button type="button" className="link-btn" onClick={() => setRanked(true)}>rank them</button></>}.</p>}
            </>}
            <Tip bind={tip} W={W} H={H} measure={measure} total={shareBase} />
          </div>
          <Panel n={sel} measure={measure} total={sel.id === here.id ? 0 : shareBase} zoom={zoom} fed={sel.entity && (sel.kind === "index" || sel.kind === "sourcetype") ? fedOf(sel.entity.id) : undefined} />
        </div>
      )}

      <div className="size-charts">
        {trend && (
          <section className="size-card size-card-wide" aria-labelledby="size-trend-h">
            <h2 id="size-trend-h">Events a day: {here.name}</h2>
            <p className="muted small">The largest parts here by their events, stacked. Hover a day for its numbers; the latest day may be partial.</p>
            <StackedTrend data={trend} width={VW - 32} onPick={goTo} />
          </section>
        )}
        {capRank.length > 0 && (
          <section className="size-card" aria-labelledby="size-cap-h">
            <h2 id="size-cap-h">Closest to their size cap</h2>
            <p className="muted small">When an index reaches its cap (maxTotalDataSizeMB), its oldest data is frozen, whatever its retention. The line marks 90%.</p>
            <CapBars nodes={capRank} onPick={(n) => goTo(n.id)} selected={sel.id} />
          </section>
        )}
        <section className="size-card" aria-labelledby="size-short-h">
          <h2 id="size-short-h">Retention cut short by the cap</h2>
          {sum.cutShort.length ? (
            <>
              <p className="muted small">Nearly full, and holding less than their retention: data is frozen by size before its time.</p>
              <ul className="size-short">
                {sum.cutShort.slice(0, 10).map((c) => (
                  <li key={c.node.id}>
                    <button type="button" className="link-btn" onClick={() => goTo(c.node.id)}>{c.node.name}<StackTag instance={c.node.entity?.instance} /></button>
                    <span className="small"> holds {days(c.heldDays)} of {days(c.retentionDays)}</span>
                    <span className="size-short-bar" aria-hidden="true"><span style={{ width: `${Math.min(100, (c.heldDays / c.retentionDays) * 100)}%` }} /></span>
                  </li>
                ))}
              </ul>
            </>
          ) : <p className="muted small">None here: no nearly full index holds less than its retention.</p>}
          {sum.unread.length > 0 && (
            <>
              <h3 className="small">Held, nobody reads</h3>
              <ul className="size-short">
                {[...sum.unread].sort((a, b) => (b.index!.diskMB ?? 0) - (a.index!.diskMB ?? 0)).slice(0, 5).map((n) => (
                  <li key={n.id}><button type="button" className="link-btn" onClick={() => { setColourBy("read"); goTo(n.id); }}>{n.name}<StackTag instance={n.entity?.instance} /></button> <span className="small muted">{mbText(n.index!.diskMB ?? 0)}</span></li>
                ))}
              </ul>
            </>
          )}
        </section>
      </div>

      {listed.length > 0 && <SizeTable listed={listed} here={here} base={shareBase} measure={measure} label={about.label} zoom={zoom} />}
    </div>
  );
}

/** Every part here, largest first, fifty at a time. */
const SizeTable = memo(function SizeTable({ listed, here, base, measure, label, zoom }: { listed: SizeNode[]; here: SizeNode; base: number; measure: Measure; label: string; zoom: (n: SizeNode) => void }) {
  const [rows, setRows] = useState(50);
  useEffect(() => setRows(50), [here]);
  const about = { label };
  return (
        <>
        <div className="table-wrap">
        <table className="mini-table size-table">
          <caption className="small muted">{here.name}: {listed.length > rows ? `the largest ${rows.toLocaleString()} of ${listed.length.toLocaleString()}` : `all ${listed.length.toLocaleString()}`}, largest first</caption>
          <thead><tr><th scope="col">Name</th><th scope="col">{about.label}</th><th scope="col">Share</th><th scope="col">Size cap used</th><th scope="col">Read</th><th scope="col">Events a day, by day</th></tr></thead>
          <tbody>
            {listed.slice(0, rows).map((k) => (
              <tr key={k.id}>
                <th scope="row">{k.children?.length ? <button type="button" className="link-btn" onClick={() => zoom(k)}>{k.name}</button> : k.entity ? <Link to={entityPath(k.entity.id)}>{k.name}</Link> : k.name}</th>
                <td className="num">{k.estimated ? "≈ " : ""}{valueText(k.value, measure)}</td>
                <td className="num">{pct(k.value / (base || 1))}</td>
                <td>{k.kind === "index" && k.index?.full !== undefined ? <span className="size-full"><span className="meter"><span className="meter-fill" style={{ width: `${Math.min(100, k.index.full * 100)}%` }} /></span>{pct(k.index.full)}</span> : <span className="muted">—</span>}</td>
                <td>{k.kind === "index" ? (k.index?.internal ? <span className="muted">internal</span> : k.unread ? "nobody" : "yes") : <span className="muted">—</span>}</td>
                <td>{k.series ? <Sparkline series={k.series} width={120} height={26} label={`${k.name}, events a day`} /> : <span className="muted">—</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
        {listed.length > rows && (
          <p><button type="button" onClick={() => setRows(rows + 50)}>Show 50 more</button> {listed.length - rows <= 500
            ? <button type="button" className="link-btn" onClick={() => setRows(listed.length)}>Show all {listed.length.toLocaleString()}</button>
            : <button type="button" className="link-btn" onClick={() => setRows(rows + 500)}>Show 500 more</button>}</p>
        )}
        </>
  );
});

type Hover = { n: SizeNode; x: number; y: number };

function Tip({ bind, W, H, measure, total }: { bind: { current: (h: Hover | undefined) => void }; W: number; H: number; measure: Measure; total: number }) {
  const [hover, setHover] = useState<Hover | undefined>();
  bind.current = setHover;
  if (!hover) return null;
  return (
    <div className="size-tip" role="presentation" style={{ left: Math.min(hover.x + 12, W - 230), top: Math.min(hover.y + 12, H - 80) }}>
      <strong>{hover.n.name}</strong>
      <div>{hover.n.estimated ? "about " : ""}{valueText(hover.n.value, measure)} · {pct(hover.n.value / (total || 1))}</div>
      {hover.n.index?.full !== undefined && hover.n.kind === "index" && <div className="muted">{pct(hover.n.index.full)} of its size cap</div>}
      {hover.n.kind === "index" && hover.n.unread && <div className="muted">nobody reads it</div>}
    </div>
  );
}

function Stat({ label, value, note, warn, action }: { label: string; value: string; note?: string; warn?: boolean; action?: () => void }) {
  return <StatTile value={value} label={label} note={note} severity={warn ? "warning" : undefined} onClick={action} />;
}

/** Above this share of the whole, one part leaves the map with little else to show. */
const SKEW = 0.8;
const RANKED_MAX = 40;

/** The parts ranked, as bars on a log scale (so a part a thousandth the size still shows),
 * each labelled with its value and share. */
function RankedBars({ parts, total, measure, onPick, selected }: { parts: SizeNode[]; total: number; measure: Measure; onPick: (n: SizeNode) => void; selected?: string }) {
  const items = parts.filter((p) => p.value > 0).sort((a, b) => b.value - a.value);
  const shown = items.slice(0, RANKED_MAX);
  const max = Math.log10(Math.max(...shown.map((n) => n.value), 1) + 1), min = Math.log10((shown.at(-1)?.value ?? 0) + 1);
  const width = (v: number) => `${Math.max(2, max > min ? 15 + (85 * (Math.log10(v + 1) - min)) / (max - min) : 100)}%`;
  return (
    <>
      <ol className="size-bars size-ranked" aria-label={`Parts ranked by size, log scale`}>
        {shown.map((n) => (
          <li key={n.id} className={selected === n.id ? "selected" : ""}>
            <button type="button" className="link-btn size-bar-name" onClick={() => onPick(n)} title={n.name}>{n.name}</button>
            <span className="size-bar-track" aria-hidden="true"><span className="size-bar-fill" style={{ width: width(n.value) }} /></span>
            <span className="num small">{n.estimated ? "≈" : ""}{valueText(n.value, measure)} · {pct(n.value / (total || 1))}</span>
          </li>
        ))}
      </ol>
      {items.length > shown.length && <p className="muted small">{(items.length - shown.length).toLocaleString()} smaller parts not listed: find one by name above.</p>}
      <p className="muted small">Bar lengths are on a log scale: each step is ten times the one before. Read sizes from the numbers.</p>
    </>
  );
}

const TileView = memo(function TileView({ t, measure, total, selected, by, fed, dim, q, onPick, onHover }: {
  t: Tile; measure: Measure; total: number; selected: boolean; by: ColourBy; fed?: FedOf; dim: boolean; q: string;
  onPick: (n: SizeNode) => void; onHover: (n: SizeNode | undefined, x: number, y: number) => void;
}) {
  const { node: n, x, y, w, h } = t;
  const nested = !!n.children?.length && w > 60 && h > HEAD + 24;
  const inner = useMemo(() => (nested ? squarify(topWithOther(n.children!, 30, n.id), x + 2, y + HEAD, w - 4, h - HEAD - 2) : []), [nested, n, x, y, w, h]);
  const label = w > 46 && h > 16;
  const value = w > 70 && h > (nested ? 0 : 34);
  // Cut between words: what the tile shows is the start of its accessible name.
  const name = n.name.length * 6.6 > w - 10 ? cutAtWord(n.name, Math.max(2, Math.floor((w - 16) / 6.6) + 1)) : n.name;
  const desc = `${n.name}: ${n.estimated ? "about " : ""}${valueText(n.value, measure)}, ${pct(n.value / (total || 1))}${n.kind === "index" && n.index?.full !== undefined ? `, ${pct(n.index.full)} of its size cap` : ""}${n.kind === "index" && n.unread ? ", nobody reads it" : ""}${n.children?.length ? ". Open to see its parts" : ""}`;
  const move = (e: React.MouseEvent) => {
    const r = (e.currentTarget as SVGGElement).ownerSVGElement!.getBoundingClientRect();
    onHover(n, e.clientX - r.left, e.clientY - r.top);
  };
  return (
    <>
    <g className={`size-tile ${selected ? "selected" : ""} ${dim ? "dim" : ""}`} role="button" tabIndex={0} aria-label={desc}
      onClick={() => onPick(n)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(n); } }}
      onMouseMove={move} onMouseLeave={() => onHover(undefined, 0, 0)}>
      <rect x={x + 1} y={y + 1} width={Math.max(0, w - 2)} height={Math.max(0, h - 2)} rx={4} className={`size-rect ${nested ? "size-none" : tone(n, by, fed)}`} />
      {inner.map((c) => (
        <rect key={c.node.id} x={c.x + 1} y={c.y + 1} width={Math.max(0, c.w - 2)} height={Math.max(0, c.h - 2)} rx={3} className={`size-rect size-inner ${c.node.kind === "other" ? "size-other-inner" : tone(c.node, by, fed)} ${q && !dim && !lowerName(n).includes(q) && !lowerName(c.node).includes(q) ? "dim" : ""}`} />
      ))}
      {label && <text x={x + 7} y={y + 14} className={`size-label ${nested ? "size-ink-none" : ink(tone(n, by, fed))}`}>{name}</text>}
      {label && value && !nested && <text x={x + 7} y={y + 29} className={`size-value ${ink(tone(n, by, fed))}`}>{n.estimated ? "≈ " : ""}{valueText(n.value, measure)}</text>}
      {selected && <rect x={x + 2.5} y={y + 2.5} width={Math.max(0, w - 5)} height={Math.max(0, h - 5)} rx={3} className="size-focus" />}
    </g>
    {/* Each part inside says what it is, where it has room: no unnamed blocks. Drawn beside the
        tile's button, not in it: the button's name is the tile's own (what speech input says),
        and the parts' names are not part of it. Clicks pass through to the tile. */}
    {inner.some((c) => c.w > 54 && c.h > 20) && (
      <g className={`size-inner-labels${dim ? " dim" : ""}`} aria-hidden="true">
        {inner.filter((c) => c.w > 54 && c.h > 20).map((c) => {
          const other = c.node.kind === "other";
          const cls = other ? "size-ink-none" : ink(tone(c.node, by, fed));
          const room = Math.max(1, Math.floor((c.w - 14) / 6.2));
          const nm = c.node.name.length > room ? `${c.node.name.slice(0, Math.max(1, room - 1))}…` : c.node.name;
          return (
            <g key={`${c.node.id}-t`} className="size-inner-label">
              <text x={c.x + 7} y={c.y + 16} className={`size-value ${cls}`}>{nm}</text>
              {c.h > 38 && c.w > 70 && <text x={c.x + 7} y={c.y + 30} className={`size-value ${cls}`}>{c.node.estimated ? "≈ " : ""}{valueText(c.node.value, measure)}</text>}
            </g>
          );
        })}
      </g>
    )}
    </>
  );
});

function Panel({ n, measure, total, zoom, fed }: { n: SizeNode; measure: Measure; total: number; zoom: (n: SizeNode) => void; fed?: number }) {
  const f = n.index;
  const kind = n.kind === "stack" ? "Stack" : n.kind === "index" ? "Index" : n.kind === "sourcetype" ? "Sourcetype, in this index" : n.kind === "other" ? "Smaller items, together" : "Everything shown";
  return (
    <aside className="bloom-panel" aria-label="Selected">
      <div className="muted small">{kind}</div>
      <h2 className="size-panel-title">{n.name}</h2>
      <p className="small">{n.estimated ? "About " : ""}{valueText(n.value, measure)}{n.kind !== "root" && total ? ` · ${pct(n.value / total)} of what is shown` : ""}</p>
      <div className="bloom-actions">
        {n.children?.length ? <button type="button" className="btn btn-small" onClick={() => zoom(n)}>Open its parts</button> : null}
        {n.entity && <Link className="small" to={entityPath(n.entity.id)}>Open its page</Link>}
        {n.entity && <Link className="small" to={`/dataflow?view=graph&start=${encodeURIComponent(n.entity.id)}`}>Show in graph</Link>}
      </div>
      {f && (
        <dl className="bloom-facts">
          {n.kind === "sourcetype" && <div><dt>Note</dt><dd>The index&apos;s figures below; this sourcetype&apos;s part is its share of the index&apos;s events.</dd></div>}
          {f.diskMB !== undefined && <div><dt>Disk size</dt><dd>{mbText(f.diskMB)}</dd></div>}
          {f.capMB !== undefined && <div><dt>Size cap</dt><dd>{mbText(f.capMB)}</dd></div>}
          {f.full !== undefined && <div><dt>Cap used</dt><dd><span className="size-full"><span className="meter"><span className="meter-fill" style={{ width: `${Math.min(100, f.full * 100)}%` }} /></span>{pct(f.full)}</span>{f.full >= 1 ? <span className="badge badge-warn"> over the cap: the oldest data is frozen early</span> : f.full >= 0.9 ? <span className="badge badge-warn"> nearly full: the oldest data will be frozen early</span> : null}</dd></div>}
          {f.fullInDays !== undefined && f.full !== undefined && f.full < 1 && <div><dt>Full in</dt><dd>about {days(f.fullInDays)} <span className="muted">(estimate: the size so far over the {days(f.spanDays!)} of data held)</span></dd></div>}
          {f.retentionDays !== undefined && <div><dt>Kept for</dt><dd>{days(f.retentionDays)}</dd></div>}
          {f.spanDays !== undefined && <div><dt>Data held</dt><dd>{days(f.spanDays)}</dd></div>}
          {f.licenceMBPerDay !== undefined && <div><dt>License a day</dt><dd>{mbText(f.licenceMBPerDay)}</dd></div>}
          {f.perDay > 0 && <div><dt>Events a day (7-day average)</dt><dd>{valueText(f.perDay, "daily").replace(" a day", "")}</dd></div>}
          {f.stored !== undefined && <div><dt>Events stored</dt><dd>{f.stored.toLocaleString()}</dd></div>}
        </dl>
      )}
      {n.series && (
        <div className="size-panel-trend"><span className="small muted">Events by day</span> <Sparkline series={n.series} width={150} height={32} label={`${n.name}, events a day`} /></div>
      )}
      {fed !== undefined && n.entity && (
        <p className="small">{fed ? <>Feeds {fed.toLocaleString()} detection{fed === 1 ? "" : "s"} that can fire: <Link to={entityPath(n.entity.id)}>see what cutting it loses</Link>.</> : <span className="muted">Feeds no detection that can fire.</span>}</p>
      )}
      {n.kind === "index" && n.unread && <p className="small"><span className="badge badge-warn">nobody reads it</span> no search, dashboard, data model or other reader was found.</p>}
      {n.children?.length ? (
        <>
          <p className="small muted">Largest parts</p>
          <ol className="bloom-neighbours small">
            {partsOf(n).slice(0, 5).map((c) => <li key={c.id}>{c.name} <span className="muted">{c.estimated ? "≈ " : ""}{valueText(c.value, measure)}</span></li>)}
          </ol>
        </>
      ) : null}
      <div className="bloom-help small muted">Select a tile to open its parts; the path above goes back. The table under the map lists the same figures.</div>
    </aside>
  );
}
