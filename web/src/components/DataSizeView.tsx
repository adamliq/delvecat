import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import type { FlowIndex } from "../lib/dataFlow";
import {
  FULL_STEPS, MEASURES, findNode, fullStep, partsOf, mbText, sizeTree, squarify, topWithOther, valueText,
  type Measure, type SizeNode, type Tile,
} from "../lib/dataSize";
import { entityPath } from "../lib/routes";

const HEAD = 18; // the header strip of a tile holding smaller tiles

const pct = (v: number) => (v > 0 && v < 0.001 ? "under 0.1%" : `${v >= 0.995 ? Math.round(v * 100).toLocaleString() : (v * 100).toFixed(v < 0.1 ? 1 : 0)}%`);
const days = (d: number) => (d >= 730 ? `${(d / 365).toFixed(1)} years` : d >= 1.5 ? `${Math.round(d).toLocaleString()} days` : `${Math.max(1, Math.round(d * 24))} hours`);

/** Tile fill and ink by how full its index is; a stack or "other" is neutral. */
const tone = (n: SizeNode) => {
  if (n.kind === "other") return "size-other";
  const s = n.kind === "index" || n.kind === "sourcetype" ? fullStep(n.index) : undefined;
  return s === undefined ? "size-none" : `size-${s}`;
};

/** How big the data is: a treemap of stacks, indexes and sourcetypes, by one measure. */
export function DataSizeView({ catalog, flows, focus, setFocus, measure, setMeasure }: {
  catalog: Catalog; flows: FlowIndex[];
  focus?: string; setFocus: (id: string | undefined) => void;
  measure: Measure; setMeasure: (m: Measure) => void;
}) {
  const [internal, setInternal] = useState(false);
  const [selected, setSelected] = useState<string | undefined>();
  const [hover, setHover] = useState<{ n: SizeNode; x: number; y: number } | undefined>();
  const wrap = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(900);
  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(280, Math.floor(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const H = W < 600 ? 380 : 540;

  const root = useMemo(() => sizeTree(catalog, measure, { internal, flows }), [catalog, measure, internal, flows]);
  const path = (focus && findNode(root, focus)) || [root];
  const here = path[path.length - 1];
  const kids = partsOf(here);
  const tiles = useMemo(() => squarify(kids, 0, 0, W, H), [kids, W, H]);
  const sel = (selected && findNode(root, selected)?.at(-1)) || here;
  const about = MEASURES.find((m) => m.id === measure)!;
  const anyEstimate = kids.some((k) => k.kind === "sourcetype");
  const zoom = (n: SizeNode) => {
    setSelected(n.id);
    if (n.children?.length) { setFocus(n.id); setHover(undefined); }
  };

  return (
    <div className="size-view">
      <div className="topo-toolbar size-toolbar">
        <div className="seg" role="group" aria-label="Measure">
          {MEASURES.map((m) => (
            <button key={m.id} type="button" aria-pressed={measure === m.id} className={measure === m.id ? "active" : ""} onClick={() => setMeasure(m.id)} title={m.about}>{m.label}</button>
          ))}
        </div>
        <label className="small"><input type="checkbox" checked={internal} onChange={(e) => setInternal(e.target.checked)} /> Include internal indexes</label>
        <span className="size-legend small" aria-label="Colour: how full the index is against its size cap">
          <span className="muted">Share of size cap used:</span>
          {FULL_STEPS.map((s, i) => <span key={s} className="bloom-legend-item"><span className={`size-swatch size-${i}`} aria-hidden="true" />{s}</span>)}
          <span className="bloom-legend-item"><span className="size-swatch size-none" aria-hidden="true" />no cap or not an index</span>
        </span>
      </div>
      <p className="muted small">{about.about} {anyEstimate && measure !== "daily" ? "A sourcetype's part of an index is estimated from its share of the index's events." : ""}</p>
      <nav aria-label="Where you are" className="size-crumbs">
        {path.map((n, i) => (
          <span key={n.id}>
            {i > 0 && <span aria-hidden="true"> › </span>}
            {i < path.length - 1
              ? <button type="button" className="link-btn" onClick={() => { setFocus(n.id === "root" ? undefined : n.id); setSelected(undefined); }}>{n.name}</button>
              : <strong aria-current="location">{n.name}</strong>}
          </span>
        ))}
        <span className="muted small"> · {valueText(here.value, measure)}</span>
      </nav>

      {!kids.length ? (
        <p className="muted">Nothing to show by {about.label.toLowerCase()}{internal ? "" : " (internal indexes are left out)"}. The build counts it where it can search the indexers&apos; <code>_internal</code> data and read index settings.</p>
      ) : (
        <div className="bloom-body">
          <div ref={wrap} className="size-map" onMouseLeave={() => setHover(undefined)}>
            <svg className="size-svg" width={W} height={H} viewBox={`0 0 ${W} ${H}`} role="group" aria-label={`${here.name}: ${kids.length} parts by ${about.label.toLowerCase()}`}>
              {tiles.map((t) => <TileView key={t.node.id} t={t} measure={measure} total={here.value} selected={sel.id === t.node.id}
                onPick={zoom} onHover={(n, x, y) => setHover(n ? { n, x, y } : undefined)} />)}
            </svg>
            {hover && (
              <div className="size-tip" role="presentation" style={{ left: Math.min(hover.x + 12, W - 230), top: Math.min(hover.y + 12, H - 70) }}>
                <strong>{hover.n.name}</strong>
                <div>{hover.n.estimated ? "about " : ""}{valueText(hover.n.value, measure)} · {pct(hover.n.value / (here.value || 1))}</div>
                {hover.n.index?.full !== undefined && hover.n.kind === "index" && <div className="muted">{pct(hover.n.index.full)} of its size cap</div>}
              </div>
            )}
          </div>
          <Panel n={sel} measure={measure} total={sel.id === here.id ? 0 : here.value} zoom={zoom} />
        </div>
      )}

      {kids.length > 0 && (
        <table className="data-table size-table">
          <caption className="small muted">{here.name}, largest first</caption>
          <thead><tr><th scope="col">Name</th><th scope="col">{about.label}</th><th scope="col">Share</th><th scope="col">Size cap used</th></tr></thead>
          <tbody>
            {kids.map((k) => (
              <tr key={k.id}>
                <th scope="row">{k.children?.length ? <button type="button" className="link-btn" onClick={() => zoom(k)}>{k.name}</button> : k.entity ? <Link to={entityPath(k.entity.id)}>{k.name}</Link> : k.name}</th>
                <td className="num">{k.estimated ? "≈ " : ""}{valueText(k.value, measure)}</td>
                <td className="num">{pct(k.value / (here.value || 1))}</td>
                <td>{k.kind === "index" && k.index?.full !== undefined ? <span className="size-full"><span className="meter"><span className="meter-fill" style={{ width: `${Math.min(100, k.index.full * 100)}%` }} /></span>{pct(k.index.full)}</span> : <span className="muted">—</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function TileView({ t, measure, total, selected, onPick, onHover }: {
  t: Tile; measure: Measure; total: number; selected: boolean;
  onPick: (n: SizeNode) => void; onHover: (n: SizeNode | undefined, x: number, y: number) => void;
}) {
  const { node: n, x, y, w, h } = t;
  const nested = !!n.children?.length && w > 60 && h > HEAD + 24;
  const inner = useMemo(() => (nested ? squarify(topWithOther(n.children!, 30, n.id), x + 2, y + HEAD, w - 4, h - HEAD - 2) : []), [nested, n, x, y, w, h]);
  const label = w > 46 && h > 16;
  const value = w > 70 && h > (nested ? 0 : 34);
  const name = n.name.length * 6.6 > w - 10 ? `${n.name.slice(0, Math.max(1, Math.floor((w - 16) / 6.6)))}…` : n.name;
  const desc = `${n.name}: ${n.estimated ? "about " : ""}${valueText(n.value, measure)}, ${pct(n.value / (total || 1))}${n.kind === "index" && n.index?.full !== undefined ? `, ${pct(n.index.full)} of its size cap` : ""}${n.children?.length ? ". Open to see its parts" : ""}`;
  const move = (e: React.MouseEvent) => {
    const r = (e.currentTarget as SVGGElement).ownerSVGElement!.getBoundingClientRect();
    onHover(n, e.clientX - r.left, e.clientY - r.top);
  };
  return (
    <g className={`size-tile ${selected ? "selected" : ""}`} role="button" tabIndex={0} aria-label={desc}
      onClick={() => onPick(n)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(n); } }}
      onMouseMove={move} onMouseLeave={() => onHover(undefined, 0, 0)}>
      <rect x={x + 1} y={y + 1} width={Math.max(0, w - 2)} height={Math.max(0, h - 2)} rx={4} className={`size-rect ${nested ? "size-none" : tone(n)}`} />
      {inner.map((c) => (
        <rect key={c.node.id} x={c.x + 1} y={c.y + 1} width={Math.max(0, c.w - 2)} height={Math.max(0, c.h - 2)} rx={3} className={`size-rect size-inner ${tone(c.node)}`} />
      ))}
      {label && <text x={x + 7} y={y + 14} className={`size-label ${nested ? "size-ink-none" : tone(n).replace("size-", "size-ink-")}`}>{name}</text>}
      {label && value && !nested && <text x={x + 7} y={y + 29} className={`size-value ${tone(n).replace("size-", "size-ink-")}`}>{n.estimated ? "≈ " : ""}{valueText(n.value, measure)}</text>}
      {selected && <rect x={x + 2.5} y={y + 2.5} width={Math.max(0, w - 5)} height={Math.max(0, h - 5)} rx={3} className="size-focus" />}
    </g>
  );
}

function Panel({ n, measure, total, zoom }: { n: SizeNode; measure: Measure; total: number; zoom: (n: SizeNode) => void }) {
  const f = n.index;
  const kind = n.kind === "stack" ? "Stack" : n.kind === "index" ? "Index" : n.kind === "sourcetype" ? "Sourcetype, in this index" : n.kind === "other" ? "Smaller items, together" : "Everything shown";
  return (
    <aside className="bloom-panel" aria-label="Selected">
      <div className="muted small">{kind}</div>
      <h2 className="size-panel-title">{n.name}</h2>
      <p className="small">{n.estimated ? "About " : ""}{valueText(n.value, measure)}{n.kind !== "root" && total ? ` · ${pct(n.value / total)} of what is shown` : ""}</p>
      <div className="bloom-actions">
        {n.children?.length ? <button type="button" className="small" onClick={() => zoom(n)}>Open its parts</button> : null}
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
          {f.licenceMBPerDay !== undefined && <div><dt>Licence a day</dt><dd>{mbText(f.licenceMBPerDay)}</dd></div>}
          {f.perDay > 0 && <div><dt>Events a day</dt><dd>{valueText(f.perDay, "daily").replace(" a day", "")}</dd></div>}
          {f.stored !== undefined && <div><dt>Events stored</dt><dd>{f.stored.toLocaleString()}</dd></div>}
        </dl>
      )}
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
