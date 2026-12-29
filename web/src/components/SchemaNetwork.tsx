import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type SimulationNodeDatum } from "d3-force";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { fieldName } from "../lib/fieldLineage";
import { entityPath } from "../lib/routes";
import { runLayout } from "./bloom/runLayout";
import { nearestInDirection } from "./bloom/geometry";
import { rovingStop } from "../lib/roving";
import { dataModelsOf, fieldType, schemaFields, similarity } from "../lib/schema";
import { cutAtWord } from "../lib/cutText";

export type NetworkMode = "fields" | "overlap" | "matrix";
/** Above this many sourcetypes the matrix is the default: a network of them is a hairball. */
export const NETWORK_DEFAULT_MAX = 25;

interface Node extends SimulationNodeDatum {
  id: string;
  kind: "st" | "field";
  label: string;
  r: number;
  st?: Entity;
  colorSlot?: number; // 1-3, or undefined for "other / not mapped"
  members?: { st: Entity; field: Entity }[];
  inconsistent?: boolean;
  labelled?: boolean;
  /** Where the label goes, relative to the node: chosen so labels do not overlap; none
   * when there is no room (the name shows on hover and focus). */
  labelAt?: { dx: number; dy: number; anchor: "start" | "end" | "middle" };
}
interface Edge { source: string | Node; target: string | Node; weight: number; shared?: string[] }

const W = 900;
/** Beyond this a force layout is unreadable (and slow): show the sourcetypes with most fields. */
export const MAX_SOURCETYPES = 60;
/** Field nodes shown: the most shared, so the graph stays legible. */
export const MAX_FIELDS = 40;
/** Field names labelled; the rest are named on hover and in the detail panel. */
const LABELLED_FIELDS = 20;
/** In overlap mode keep each sourcetype's strongest links only. */
const LINKS_PER_NODE = 3;
const H = 560;
/** The narrowest cut of the drawing shown (in its own units): a small network is not blown up. */
const MIN_VIEW_W = 820;
const LAYOUT_TICKS = 320;
// Cut between words: the label is the visible part of the node's accessible name.
const truncate = cutAtWord;

/** Data models ranked by how many of the given sourcetypes feed them; the top three get a color. */
export function modelSlots(catalog: Catalog, sts: Entity[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const s of sts) for (const m of dataModelsOf(catalog, s)) counts.set(m.name, (counts.get(m.name) ?? 0) + 1);
  const ranked = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 3);
  return new Map(ranked.map(([name], i) => [name, i + 1]));
}

/**
 * Sourcetypes and the field names they share (fields mode), or sourcetypes linked
 * by how many fields they share (overlap mode). Laid out once with a force
 * simulation; hover or focus a node to see its neighbors, select it for details.
 */
export function SchemaNetwork({ catalog, sourcetypes: all, mode, minShared }: {
  catalog: Catalog; sourcetypes: Entity[]; mode: NetworkMode; minShared: number;
}) {
  const sourcetypes = useMemo(() => all.length <= MAX_SOURCETYPES ? all
    : [...all].sort((a, b) => schemaFields(catalog, b).length - schemaFields(catalog, a).length || a.name.localeCompare(b.name)).slice(0, MAX_SOURCETYPES),
  [catalog, all]);
  const [hover, setHover] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const slots = useMemo(() => modelSlots(catalog, sourcetypes), [catalog, sourcetypes]);

  const { nodes, edges, hiddenFields } = useMemo(() => {
    let hiddenFields = 0;
    const fieldsOf = new Map(sourcetypes.map((s) => [s.id, schemaFields(catalog, s)]));
    // A sourcetype on two stacks would be two nodes of one name (to the eye and to a screen
    // reader): where a name repeats, its label says which stack.
    const seen = new Set<string>(), twice = new Set<string>();
    for (const s of sourcetypes) { const n = s.displayName ?? s.name; (seen.has(n) ? twice : seen).add(n); }
    const nodes: Node[] = sourcetypes.map((s) => {
      const model = dataModelsOf(catalog, s).find((m) => slots.has(m.name));
      const name = s.displayName ?? s.name;
      return { id: s.id, kind: "st", st: s, label: twice.has(name) ? `${name} (${s.instance})` : name, r: 6 + Math.sqrt(fieldsOf.get(s.id)!.length) * 1.6, colorSlot: model ? slots.get(model.name) : undefined };
    });
    const edges: Edge[] = [];
    if (mode === "fields") {
      const byName = new Map<string, { st: Entity; field: Entity }[]>();
      for (const s of sourcetypes) for (const f of fieldsOf.get(s.id)!) {
        const n = fieldName(f);
        const list = byName.get(n);
        if (list) list.push({ st: s, field: f });
        else byName.set(n, [{ st: s, field: f }]);
      }
      const shared = [...byName].filter(([, members]) => members.length >= minShared)
        .sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]));
      shared.slice(0, MAX_FIELDS).forEach(([name, members], rank) => {
        const types = new Set(members.map((m) => fieldType(m.field)).filter((t) => t !== "unknown"));
        nodes.push({ id: `field:${name}`, kind: "field", label: name, r: Math.min(14, 3 + Math.sqrt(members.length) * 1.5), members,
          inconsistent: types.size > 1, labelled: rank < LABELLED_FIELDS });
        for (const m of members) edges.push({ source: m.st.id, target: `field:${name}`, weight: 1 });
      });
      hiddenFields = Math.max(0, shared.length - MAX_FIELDS);
    } else {
      const names = new Map(sourcetypes.map((s) => [s.id, new Set(fieldsOf.get(s.id)!.map(fieldName))]));
      const candidates: Edge[] = [];
      for (let i = 0; i < sourcetypes.length; i++) for (let j = i + 1; j < sourcetypes.length; j++) {
        const sim = similarity(names.get(sourcetypes[i].id)!, names.get(sourcetypes[j].id)!);
        if (sim.shared.length >= minShared) candidates.push({ source: sourcetypes[i].id, target: sourcetypes[j].id, weight: sim.shared.length, shared: sim.shared });
      }
      // Keep a link when it is among the strongest few of either end, so the graph stays readable.
      const best = new Map<string, number>();
      const byNode = new Map<string, number[]>();
      for (const e of candidates) for (const id of [e.source as string, e.target as string]) {
        const ws = byNode.get(id);
        if (ws) ws.push(e.weight);
        else byNode.set(id, [e.weight]);
      }
      for (const [id, ws] of byNode) best.set(id, ws.sort((a, b) => b - a)[Math.min(LINKS_PER_NODE, ws.length) - 1]);
      for (const e of candidates) if (e.weight >= best.get(e.source as string)! || e.weight >= best.get(e.target as string)!) edges.push(e);
    }
    return { nodes, edges, hiddenFields };
  }, [catalog, sourcetypes, mode, minShared, slots]);

  // The layout runs a fixed number of steps a few at a time, one batch a frame, so the page
  // never freezes and the result is the same each time.
  const [laidOut, setLaidOut] = useState<object | null>(null);
  const box = useRef<[number, number, number, number]>([0, 0, W, H]);
  useEffect(() => {
    if (mode === "matrix" || !nodes.length) return;
    for (const n of nodes) { n.x = n.y = n.vx = n.vy = undefined; n.labelAt = undefined; } // start afresh each run
    const sim = forceSimulation(nodes)
      .force("link", forceLink<Node, Edge>(edges).id((d) => d.id).distance((e) => (mode === "fields" ? 55 : 190 - Math.min(120, e.weight * 8))).strength(mode === "fields" ? 0.5 : 0.3))
      .force("charge", forceManyBody().strength(mode === "fields" ? -140 : -420))
      .force("x", forceX(W / 2).strength(0.06))
      .force("y", forceY(H / 2).strength(0.09))
      .force("collide", forceCollide<Node>((d) => d.r + 8))
      .stop();
    return runLayout(sim, {
      perFrame: 40, max: LAYOUT_TICKS,
      onDone: () => {
        for (const n of nodes) {
          n.x = Math.max(n.r + 4, Math.min(W - n.r - 4, n.x ?? W / 2));
          n.y = Math.max(n.r + 4, Math.min(H - n.r - 4, n.y ?? H / 2));
        }
        placeLabels(nodes);
        // The drawing is cut to what was laid out (names included), so a small network fills
        // its box; never zoomed in beyond a readable size.
        let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
        for (const n of nodes) {
          const x = n.x ?? 0, y = n.y ?? 0;
          x0 = Math.min(x0, x - n.r); x1 = Math.max(x1, x + n.r); y0 = Math.min(y0, y - n.r); y1 = Math.max(y1, y + n.r);
          if ((n.kind === "st" || n.labelled) && n.labelAt) {
            const w = Math.min(n.label.length, 24) * 7.2, lx = x + n.labelAt.dx;
            const l = n.labelAt.anchor === "end" ? lx - w : n.labelAt.anchor === "middle" ? lx - w / 2 : lx;
            x0 = Math.min(x0, l); x1 = Math.max(x1, l + w); y0 = Math.min(y0, y + n.labelAt.dy - 12); y1 = Math.max(y1, y + n.labelAt.dy + 4);
          }
        }
        const bw = Math.max(x1 - x0 + 40, MIN_VIEW_W), bh = Math.max(y1 - y0 + 40, MIN_VIEW_W * 0.3);
        box.current = [(x0 + x1) / 2 - bw / 2, (y0 + y1) / 2 - bh / 2, bw, bh];
        setLaidOut(nodes);
      },
    });
  }, [nodes, edges, mode]);
  const ready = laidOut === nodes;
  const nodeEls = useRef(new Map<string, SVGGElement>());
  // One Tab stop for the network (up to a hundred nodes): the selected node, else the one
  // last focused, else the first; arrow keys move between them.
  const [lastFocus, setLastFocus] = useState<string | undefined>(undefined);
  const tabStop = rovingStop(nodes.map((n) => n.id), selected ?? lastFocus);

  const node = (e: Edge, end: "source" | "target") => e[end] as Node;
  const neighbors = useMemo(() => {
    const m = new Map<string, Set<string>>(nodes.map((n) => [n.id, new Set([n.id])]));
    // Ids until the layout has run (it swaps them for the nodes).
    const idOf = (x: string | Node) => (typeof x === "string" ? x : x.id);
    for (const e of edges) { const a = idOf(e.source), b = idOf(e.target); m.get(a)?.add(b); m.get(b)?.add(a); }
    return m;
  }, [nodes, edges, laidOut]); // eslint-disable-line react-hooks/exhaustive-deps
  const focus = hover ?? selected;
  const near = focus ? neighbors.get(focus) : undefined;
  const sel = nodes.find((n) => n.id === selected);
  const legendSlots = [...slots.entries()].sort((a, b) => a[1] - b[1]);

  if (!sourcetypes.length) return <p className="muted">No sourcetypes match the filters.</p>;

  return (
    <div className="stack">
      {(all.length > sourcetypes.length || hiddenFields > 0) && (
        <p className="muted small">
          {all.length > sourcetypes.length && <>Showing the {sourcetypes.length} sourcetypes with the most fields, of {all.length.toLocaleString()} that match. </>}
          {hiddenFields > 0 && <>Showing the {MAX_FIELDS} most shared fields ({hiddenFields} more not drawn). </>}
          Filter by data model, owner or search, or raise "shared by at least", to see others.
        </p>
      )}
      {mode === "matrix" ? <SchemaMatrix catalog={catalog} sourcetypes={sourcetypes} minShared={minShared} /> : <>
      {!ready ? <div className="network-box network-pending" role="status" style={{ aspectRatio: `${W} / ${H}` }}><p className="muted small">Laying out {nodes.length} objects…</p></div> : <div className="network-box">
        <svg viewBox={box.current.join(" ")} className="network-svg" role="group" aria-label={mode === "fields" ? "Network of sourcetypes and the field names they share" : "Network of sourcetypes linked by shared fields"}>
          {edges.map((e, i) => {
            const a = node(e, "source"), b = node(e, "target");
            const lit = focus && (a.id === focus || b.id === focus);
            return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y}
              className={`net-edge${lit ? " net-edge-lit" : focus ? " net-edge-dim" : ""}`}
              strokeWidth={mode === "overlap" ? Math.min(1 + e.weight * 0.6, 7) : 1} />;
          })}
          {nodes.map((n) => {
            const dim = near && !near.has(n.id);
            const cls = n.kind === "st" ? `net-st ${n.colorSlot ? `net-slot-${n.colorSlot}` : "net-other"}` : `net-field${n.inconsistent ? " net-inconsistent" : ""}`;
            return (
              <g key={n.id} transform={`translate(${n.x},${n.y})`} className={`net-node${dim ? " net-dim" : ""}${selected === n.id ? " net-selected" : ""}`}
                tabIndex={n.id === tabStop ? 0 : -1} role="button" aria-label={n.kind === "st" ? `Sourcetype ${n.label}` : `Field ${n.label}, in ${n.members!.length} sourcetypes${n.inconsistent ? ", typed inconsistently" : ""}`}
                onMouseEnter={() => setHover(n.id)} onMouseLeave={() => setHover(null)} onFocus={() => { setHover(n.id); setLastFocus(n.id); }} onBlur={() => setHover(null)}
                onClick={() => setSelected(selected === n.id ? null : n.id)}
                ref={(el) => { if (el) nodeEls.current.set(n.id, el); else nodeEls.current.delete(n.id); }}
                onKeyDown={(ev) => {
                  if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); setSelected(selected === n.id ? null : n.id); }
                  else if (ev.key.startsWith("Arrow")) {
                    // As in the object graphs (bloom/geometry.ts): to the nearest node that way, linked ones first.
                    ev.preventDefault();
                    const pt = (m: Node) => ({ id: m.id, x: m.x ?? 0, y: m.y ?? 0 });
                    const to = nearestInDirection(pt(n), nodes.map(pt), ev.key, neighbors.get(n.id) ?? new Set());
                    if (to) nodeEls.current.get(to)?.focus();
                  }
                }}>
                <circle r={Math.max(n.r + 6, 12)} className="net-hit" />
                <circle r={n.r} className={cls} />
                {n.inconsistent && <text className="net-glyph" y={3.5} textAnchor="middle">!</text>}
                <title>{n.kind === "st" ? n.label : `${n.label}: in ${n.members!.length} sourcetypes`}</title>
                {(n.kind === "st" || n.labelled) && n.labelAt && (
                  <text x={n.labelAt.dx} y={n.labelAt.dy} textAnchor={n.labelAt.anchor} className={`net-label${n.kind === "field" ? " net-label-field" : ""}`}>{truncate(n.label, 24)}</text>
                )}
                {!n.labelAt && focus === n.id && <text x={n.r + 4} y={4} className="net-label net-label-hover">{truncate(n.label, 32)}</text>}
              </g>
            );
          })}
        </svg>
      </div>}
      {ready && nodes.some((n) => (n.kind === "st" || n.labelled) && !n.labelAt) && <p className="muted small">Names without room are left off; hover or focus a node to see it.</p>}
      <ul className="legend" aria-label="Legend">
        {legendSlots.map(([name, slot]) => <li key={name}><span className={`net-key net-slot-${slot}`} />{name}</li>)}
        <li><span className="net-key net-other" />Other or not mapped</li>
        {mode === "fields" && <li><span className="net-key net-key-field" />Shared field</li>}
        {mode === "fields" && <li><span className="net-key net-key-field net-inconsistent-key">!</span>Typed inconsistently</li>}
      </ul>
      <div className="network-detail" aria-live="polite">
        {!sel ? <p className="muted small">Select a sourcetype or field to see how it connects. Hover to highlight its neighbors; arrow keys move to the next node that way.</p>
          : sel.kind === "st" ? <SourcetypeDetail catalog={catalog} st={sel.st!} sourcetypes={sourcetypes} />
          : <FieldDetail node={sel} />}
      </div>
      </>}
    </div>
  );
}

/** Sourcetypes (rows) by the most shared field names (columns): readable at any size. */
function SchemaMatrix({ catalog, sourcetypes, minShared }: { catalog: Catalog; sourcetypes: Entity[]; minShared: number }) {
  const { fields, has, mixed } = useMemo(() => {
    const has = new Map(sourcetypes.map((s) => [s.id, new Map(schemaFields(catalog, s).map((f) => [fieldName(f), f]))]));
    const count = new Map<string, number>();
    for (const m of has.values()) for (const n of m.keys()) count.set(n, (count.get(n) ?? 0) + 1);
    const fields = [...count].filter(([, c]) => c >= minShared).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, MATRIX_FIELDS);
    const mixed = new Set(fields.map(([n]) => n).filter((n) => new Set([...has.values()].map((m) => m.get(n)).filter(Boolean).map((f) => fieldType(f!)).filter((t) => t !== "unknown")).size > 1));
    return { fields, has, mixed };
  }, [catalog, sourcetypes, minShared]);
  if (!fields.length) return <p className="muted">No field is shared by {minShared} or more of these sourcetypes.</p>;
  return (
    <div className="table-wrap schema-matrix-wrap">
      <table className="schema-matrix">
        <caption className="muted small">{sourcetypes.length} sourcetypes by the {fields.length} most shared field names. ● has the field; ! the field is typed differently across sourcetypes.</caption>
        <thead><tr><th scope="col">Sourcetype</th>{fields.map(([n, c]) => <th key={n} scope="col" title={`${n}: in ${c} sourcetypes${mixed.has(n) ? ", typed differently" : ""}`}><span>{mixed.has(n) && <span className="status-warning">! </span>}{truncate(n, 18)}</span></th>)}</tr></thead>
        <tbody>{sourcetypes.map((s) => {
          const mine = has.get(s.id)!;
          return (
            <tr key={s.id}>
              <th scope="row"><Link to={`${entityPath(s.id)}?tab=fields`}>{truncate(s.displayName ?? s.name, 32)}</Link></th>
              {fields.map(([n]) => { const f = mine.get(n); return <td key={n} className={f ? "on" : ""}>{f ? <span title={`${n} (${fieldType(f)})`}>●</span> : <span className="visually-hidden">no</span>}</td>; })}
            </tr>
          );
        })}</tbody>
      </table>
    </div>
  );
}
const MATRIX_FIELDS = 30;

function SourcetypeDetail({ catalog, st, sourcetypes }: { catalog: Catalog; st: Entity; sourcetypes: Entity[] }) {
  const mine = new Set(schemaFields(catalog, st).map(fieldName));
  const others = sourcetypes.filter((o) => o.id !== st.id)
    .map((o) => ({ o, ...similarity(mine, new Set(schemaFields(catalog, o).map(fieldName))) }))
    .filter((r) => r.shared.length).sort((a, b) => b.shared.length - a.shared.length);
  return (
    <>
      <h3><Link to={`${entityPath(st.id)}?tab=fields`}>{st.displayName ?? st.name}</Link></h3>
      <p className="small">Shares field names with {others.length} other sourcetype{others.length === 1 ? "" : "s"} in view.</p>
      {others.length > 0 && (
        <div className="table-wrap">
          <table className="mini-table"><caption className="visually-hidden">{`Sourcetypes that share field names with ${st.displayName ?? st.name}`}</caption>
            <thead><tr><th>Sourcetype</th><th>Shared fields</th><th /></tr></thead>
            <tbody>{others.slice(0, 8).map((r) => (
              <tr key={r.o.id}>
                <td><Link to={`${entityPath(r.o.id)}?tab=fields`}>{r.o.displayName ?? r.o.name}</Link></td>
                <td className="small">{r.shared.join(", ")}</td>
                <td><Link className="small" to={`/compare?a=${encodeURIComponent(st.id)}&b=${encodeURIComponent(r.o.id)}`}>Compare</Link></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </>
  );
}

function FieldDetail({ node }: { node: Node }) {
  const types = [...new Set(node.members!.map((m) => fieldType(m.field)).filter((t) => t !== "unknown"))];
  return (
    <>
      <h3><code>{node.label}</code></h3>
      <p className="small">
        In {node.members!.length} sourcetypes.{" "}
        {node.inconsistent ? <span className="status-label status-warning">! Typed inconsistently: {types.join(", ")}</span>
          : types.length ? `Typed consistently as ${types[0]}.` : ""}
      </p>
      <div className="table-wrap">
        <table className="mini-table"><caption className="visually-hidden">{`Sourcetypes with the field ${node.label}`}</caption>
          <thead><tr><th>Sourcetype</th><th>Type</th></tr></thead>
          <tbody>{node.members!.map((m) => (
            <tr key={m.field.id}><td><Link to={entityPath(m.field.id)}>{m.st.displayName ?? m.st.name}</Link></td><td>{fieldType(m.field) === "unknown" ? "config" : fieldType(m.field)}</td></tr>
          ))}</tbody>
        </table>
      </div>
    </>
  );
}

type Box = [number, number, number, number]; // x1, y1, x2, y2

/** Put each label right, left, below or above its node, whichever first clears the other
 * labels and nodes (sourcetypes first: their names matter most). */
export function placeLabels(nodes: { x?: number; y?: number; r: number; kind: string; label: string; labelled?: boolean; labelAt?: { dx: number; dy: number; anchor: "start" | "end" | "middle" } }[]) {
  const taken: Box[] = nodes.map((n) => [(n.x ?? 0) - n.r, (n.y ?? 0) - n.r, (n.x ?? 0) + n.r, (n.y ?? 0) + n.r]);
  const order = [...nodes].filter((n) => n.kind === "st" || n.labelled).sort((a, b) => (a.kind === b.kind ? b.r - a.r : a.kind === "st" ? -1 : 1));
  for (const n of order) {
    const x = n.x ?? 0, y = n.y ?? 0;
    const w = Math.min(24, n.label.length) * (n.kind === "field" ? 6.6 : 7.4) + 4;
    const h = 14;
    const right = (dy: number) => ({ dx: n.r + 4, dy: dy + 4, anchor: "start" as const, box: [x + n.r + 2, y + dy - h / 2, x + n.r + 4 + w, y + dy + h / 2] as Box });
    const left = (dy: number) => ({ dx: -n.r - 4, dy: dy + 4, anchor: "end" as const, box: [x - n.r - 4 - w, y + dy - h / 2, x - n.r - 2, y + dy + h / 2] as Box });
    const options = [
      right(0), left(0),
      { dx: 0, dy: n.r + 14, anchor: "middle" as const, box: [x - w / 2, y + n.r + 2, x + w / 2, y + n.r + 2 + h] as Box },
      { dx: 0, dy: -n.r - 6, anchor: "middle" as const, box: [x - w / 2, y - n.r - 4 - h, x + w / 2, y - n.r - 4] as Box },
      right(-h), right(h), left(-h), left(h),
    ];
    const self = (t: Box) => t[0] === x - n.r && t[1] === y - n.r;
    const area = (a: Box, b: Box) => Math.max(0, Math.min(a[2], b[2]) - Math.max(a[0], b[0])) * Math.max(0, Math.min(a[3], b[3]) - Math.max(a[1], b[1]));
    const cost = (o: { box: Box }) => taken.reduce((c, t) => (self(t) ? c : c + area(o.box, t)), 0);
    const pick = options.reduce((best, o) => (cost(o) < cost(best) ? o : best), options[0]);
    // No room: a quarter or more of the label would sit on others. Leave it to hover.
    if (cost(pick) > 0.25 * w * h) { n.labelAt = undefined; continue; }
    n.labelAt = { dx: pick.dx, dy: pick.dy, anchor: pick.anchor };
    taken.push(pick.box);
  }
}
