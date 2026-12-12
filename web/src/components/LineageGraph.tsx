import { useId, useLayoutEffect, useMemo, useRef } from "react";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import { typeLabel } from "../lib/labels";
import { isReversed, lineageGraph } from "../lib/lineage";
import { BADGE_LEGEND, badges, type Badge } from "../lib/overlays";
import { entityPath } from "../lib/routes";

const NODE_W = 210;
const NODE_H = 46;
const COL_GAP = 80;
const ROW_GAP = 12;
const PAD = 12;
const MAX_PER_COLUMN = 30;
/** Room above and below the cards for links that skip a column, so they pass round cards
 * instead of under them. */
const LANE_STEP = 5;
const collator = new Intl.Collator();

export function LineageGraph({ catalog, id, up, down }: { catalog: Catalog; id: string; up: number; down: number }) {
  const scroller = useRef<HTMLDivElement>(null);
  // Unique per graph: two graphs on a page must not share the arrow marker's id.
  const arrow = `lineage-arrow-${useId().replace(/[^A-Za-z0-9_-]/g, "")}`;
  const layout = useMemo(() => layOut(catalog, id, up, down), [catalog, id, up, down]);
  useLayoutEffect(() => {
    // Keep the focused object in view when the graph is wider or taller than its box.
    const box = scroller.current;
    const focus = box?.querySelector<HTMLElement>(".lineage-node-focus");
    if (!box || !focus) return;
    // Scrolled only as far as needed: from the start (upstream on the left) when the object
    // is in view there, so no upstream column opens cut off.
    const fits = (pos: number, size: number, view: number) => pos + size <= view;
    box.scrollLeft = fits(focus.offsetLeft, focus.offsetWidth, box.clientWidth) ? 0 : Math.max(0, focus.offsetLeft - (box.clientWidth - focus.offsetWidth) / 2);
    box.scrollTop = fits(focus.offsetTop, focus.offsetHeight, box.clientHeight) ? 0 : Math.max(0, focus.offsetTop - (box.clientHeight - focus.offsetHeight) / 2);
  }, [id, up, down]);
  const { graph, columns, pos, hidden, width, fullHeight, paths: drawn, byId } = layout;
  const paths = drawn.map(({ key, d, touches, type }) => (
    <path key={key} d={d} className={`lineage-edge${touches ? " lineage-edge-focus" : ""}${type === "drillsInto" ? " lineage-edge-drill" : ""}`} markerEnd={`url(#${arrow})`}>
      <title>{type === "drillsInto" ? "drills into (navigation, not data flow)" : linkLabel(type)}</title>
    </path>
  ));

  if (graph.nodes.length <= 1) return <p className="muted">No lineage found for this object.</p>;

  return (
    <>
    <div ref={scroller} className="lineage-scroll" role="group" aria-label="Lineage graph: upstream sources on the left, downstream consumers on the right. Each object is a link; the links between them are listed after the graph.">
      <div className="lineage-canvas" style={{ width, height: fullHeight }}>
        <svg width={width} height={fullHeight} className="lineage-svg" aria-hidden>
          <defs>
            <marker id={arrow} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M0,0 L10,5 L0,10 z" className="lineage-arrow" />
            </marker>
          </defs>
          {paths}
        </svg>
        {graph.nodes.map(({ entity }) => {
          const p = pos.get(entity.id);
          if (!p) return null;
          const broken = Boolean(entity.lineage?.unresolved?.length);
          const marks = badges(catalog, entity);
          const label = [`${typeLabel(entity.type)}: ${entity.displayName ?? entity.name}${entity.app ? ` (${entity.app})` : ""}`, ...marks.map((m) => m.title)].join("\n");
          return (
            <Link key={entity.id} to={`${entityPath(entity.id)}?tab=lineage`}
              className={`lineage-node${entity.id === id ? " lineage-node-focus" : ""}${broken ? " lineage-node-broken" : ""}`}
              style={{ left: p.x, top: p.y, width: NODE_W, height: NODE_H }}
              title={label} aria-label={label}>
              <span className="lineage-node-head">
                <span className="lineage-node-type">{typeLabel(entity.type)}{broken ? " · broken ref" : ""}</span>
                {marks.length > 0 && <span className="node-badges" aria-hidden>{marks.map((m) => <NodeBadge key={m.kind} b={m} />)}</span>}
              </span>
              <span className="lineage-node-name">{entity.displayName ?? entity.name}</span>
            </Link>
          );
        })}
        {[...hidden.entries()].map(([ci, n]) => (
          <div key={ci} className="lineage-more" style={{
            left: PAD + ci * (NODE_W + COL_GAP),
            top: (pos.get(columns[ci][MAX_PER_COLUMN - 1].entity.id)?.y ?? 0) + NODE_H + ROW_GAP,
            width: NODE_W, height: NODE_H }}>
            +{n} more
          </div>
        ))}
      </div>
    </div>
      <LinkKinds edges={graph.edges.filter((e) => pos.has(e.from) && pos.has(e.to))} name={(eid) => {
        const n = byId.get(eid);
        return n ? `${typeLabel(n.type)} ${n.displayName ?? n.name}` : eid;
      }} />
      <ul className="legend lineage-legend" aria-label="Badges">
        {BADGE_LEGEND.map((l) => (
          <li key={l.kind}><span className={`node-badge node-badge-${l.kind}`}>{l.text}</span>{l.label}</li>
        ))}
      </ul>
      {(graph.hasMoreUp || graph.hasMoreDown) && (
        <p className="muted small">
          {graph.hasMoreUp && "More upstream objects beyond this depth. "}
          {graph.hasMoreDown && "More downstream objects beyond this depth."}
        </p>
      )}
    </>
  );
}

/** Where each object and link of the lineage graph goes: worked out once per object and depth. */
function layOut(catalog: Catalog, id: string, up: number, down: number) {
  const graph = lineageGraph(catalog, id, up, down);
  const levels = [...new Set(graph.nodes.map((n) => n.level))].sort((a, b) => a - b);
  const columns = levels.map((level) =>
    graph.nodes
      .filter((n) => n.level === level)
      .sort((a, b) => collator.compare(a.entity.type, b.entity.type) || collator.compare(a.entity.name, b.entity.name)),
  );
  const pos = new Map<string, { x: number; y: number }>();
  const hidden = new Map<number, number>();
  const tallest = Math.max(...columns.map((c) => Math.min(c.length, MAX_PER_COLUMN) + (c.length > MAX_PER_COLUMN ? 1 : 0)));
  const height = PAD * 2 + tallest * (NODE_H + ROW_GAP) - ROW_GAP;
  columns.forEach((col, ci) => {
    const shown = col.slice(0, MAX_PER_COLUMN);
    const rows = shown.length + (col.length > MAX_PER_COLUMN ? 1 : 0);
    const offset = (height - (rows * (NODE_H + ROW_GAP) - ROW_GAP)) / 2;
    shown.forEach((n, ri) => pos.set(n.entity.id, { x: PAD + ci * (NODE_W + COL_GAP), y: offset + ri * (NODE_H + ROW_GAP) }));
    if (col.length > MAX_PER_COLUMN) hidden.set(ci, col.length - MAX_PER_COLUMN);
  });
  const width = PAD * 2 + columns.length * (NODE_W + COL_GAP) - COL_GAP;
  const colX = (ci: number) => PAD + ci * (NODE_W + COL_GAP);
  // A forward link that skips columns and would run under a card there goes by a lane.
  const blocked = (x1: number, y1: number, x2: number, y2: number) => {
    for (let ci = 0; ci < columns.length; ci++) {
      const cx = colX(ci);
      if (cx <= x1 || cx + NODE_W >= x2) continue;
      for (const xx of [cx, cx + NODE_W]) {
        const y = y1 + ((y2 - y1) * (xx - x1)) / (x2 - x1);
        for (const n of columns[ci].slice(0, MAX_PER_COLUMN)) {
          const p = pos.get(n.entity.id)!;
          if (y >= p.y - 2 && y <= p.y + NODE_H + 2) return true;
        }
      }
    }
    return false;
  };
  const routed: { e: (typeof graph.edges)[number]; top: boolean }[] = [];
  for (const e of graph.edges) {
    const a = pos.get(e.from), b = pos.get(e.to);
    if (!a || !b || b.x - a.x <= NODE_W + COL_GAP) continue;
    if (blocked(a.x + NODE_W, a.y + NODE_H / 2, b.x, b.y + NODE_H / 2)) routed.push({ e, top: a.y + b.y < height - NODE_H });
  }
  const lanesTop = routed.filter((r) => r.top).length, lanesBottom = routed.length - lanesTop;
  const topPad = lanesTop ? lanesTop * LANE_STEP + 8 : 0;
  const fullHeight = height + topPad + (lanesBottom ? lanesBottom * LANE_STEP + 8 : 0);
  for (const p of pos.values()) p.y += topPad;
  const lane = new Map<string, number>();
  let it = 0, ib = 0;
  for (const r of routed) lane.set(`${r.e.from}|${r.e.to}|${r.e.type}`, r.top ? topPad - 6 - LANE_STEP * it++ : height + topPad + 6 + LANE_STEP * ib++);

  const paths = graph.edges.flatMap((e) => {
    const a = pos.get(e.from);
    const b = pos.get(e.to);
    if (!a || !b) return [];
    let d: string;
    const ly = lane.get(`${e.from}|${e.to}|${e.type}`);
    if (ly !== undefined) {
      // Out into the gap after the first column, along the lane, and in from the gap before the last.
      const x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2, x2 = b.x, y2 = b.y + NODE_H / 2;
      const g1 = x1 + COL_GAP / 2, g2 = x2 - COL_GAP / 2;
      d = `M${x1},${y1} C${g1},${y1} ${g1},${ly} ${g1 + 12},${ly} L${g2 - 12},${ly} C${g2},${ly} ${g2},${y2} ${x2},${y2}`;
    } else if (a.x === b.x) {
      // Same column (e.g. an input that feeds both an index and a sourcetype): arc on the right.
      const x = a.x + NODE_W, y1 = a.y + NODE_H / 2, y2 = b.y + NODE_H / 2;
      const bulge = Math.min(COL_GAP - 16, 24 + Math.abs(y2 - y1) / 6);
      d = `M${x},${y1} C${x + bulge},${y1} ${x + bulge},${y2} ${x + 2},${y2}`;
    } else if (b.x < a.x) {
      // Flows "backwards" across columns (possible with cycles): left side to right side.
      const x1 = a.x, y1 = a.y + NODE_H / 2, x2 = b.x + NODE_W, y2 = b.y + NODE_H / 2;
      d = `M${x1},${y1} C${x1 - 40},${y1} ${x2 + 40},${y2} ${x2},${y2}`;
    } else {
      const x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2, x2 = b.x, y2 = b.y + NODE_H / 2;
      const dx = Math.max(40, (x2 - x1) / 2);
      d = `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
    }
    return [{ key: `${e.from}|${e.to}|${e.type}`, d, touches: e.from === id || e.to === id, type: e.type }];
  });

  const byId = new Map(graph.nodes.map((n) => [n.entity.id, n.entity]));
  return { graph, columns, pos, hidden, width, fullHeight, paths, byId };
}

/** The kinds of link drawn, with counts, and every link in a list a screen reader can read. */
export function LinkKinds({ edges, name }: { edges: { from: string; to: string; type: string }[]; name: (id: string) => string }) {
  if (!edges.length) return null;
  const kinds = new Map<string, number>();
  let drills = 0;
  for (const e of edges) {
    if (e.type === "drillsInto") drills++;
    else kinds.set(e.type, (kinds.get(e.type) ?? 0) + 1);
  }
  // Links are drawn the way data flows (upstream to downstream): for a consumer-to-source
  // kind (reads, uses...) the sentence starts at the downstream end.
  const sentence = (e: { from: string; to: string; type: string }) => isReversed(e.type)
    ? `${name(e.to)} ${linkLabel(e.type)} ${name(e.from)}` : `${name(e.from)} ${linkLabel(e.type)} ${name(e.to)}`;
  return (
    <>
      <p className="muted small lineage-kinds">
        {kinds.size > 0 && <>Data flow: {[...kinds].sort((a, b) => b[1] - a[1]).map(([k, n]) => `${linkLabel(k)} (${n})`).join(" · ")}. </>}
        {drills > 0 && <>Navigation, dashed: drills into ({drills}), a click-through from a panel, not data flow. </>}
        Hover a line for its kind.
      </p>
      <ul className="visually-hidden" aria-label="Links in the graph">
        {edges.map((e) => <li key={`${e.from}|${e.to}|${e.type}`}>{sentence(e)}</li>)}
      </ul>
    </>
  );
}
const linkLabel = (t: string) => t.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();

function NodeBadge({ b }: { b: Badge }) {
  return <span className={`node-badge node-badge-${b.kind}`} title={b.title}>{b.text}</span>;
}
