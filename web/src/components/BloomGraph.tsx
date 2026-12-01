/**
 * An interactive data flow graph that blooms out from one object: select a node to see
 * what it is, expand it (double-click, the Expand button or "+") to bring in its
 * neighbours, open a bundle ("+214 hosts") for its members, drag to arrange (and pin),
 * pan and zoom. Large fan-outs arrive as bundles so the graph stays readable.
 */
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type Simulation, type SimulationLinkDatum, type SimulationNodeDatum } from "d3-force";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { bloomWith, type GraphModel, type StageDef } from "../lib/graphModel";
import { typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { propLabel } from "../lib/propertyFormat";
import { PropContext, PropValue } from "./PropValue";
import { Sparkline } from "./Sparkline";

interface Node extends SimulationNodeDatum {
  id: string;
  entity?: Entity;
  /** A bundle of an object's many neighbours of one type. */
  bundle?: { type: string; members: Entity[]; links: { source: string; target: string; kind: string }[]; anchor: string };
  stage: string;
  label: string;
  weight: number;
  expanded?: boolean;
  /** Who brought it in (to fold it away again). */
  by?: string;
}
interface Edge extends SimulationLinkDatum<Node> { key: string; kind: string }

const OPEN_AT_ONCE = 25;
const MAX_NODES = 400;
const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

function radius(n: Node, maxW: number, sized?: string): number {
  if (n.bundle) return 14;
  // "*": every object by its weight (the object graph sizes everything by its links).
  if ((sized === "*" || n.stage === sized) && maxW > 0) return 9 + 17 * Math.sqrt(n.weight / maxW);
  return 9;
}

/** The node's mark: a shape for each stage, so stages read without colour too. */
function Shape({ def, r, bundle }: { def?: StageDef; r: number; bundle?: boolean }) {
  const cls = `bloom-shape${bundle ? " bloom-bundle" : ""}`;
  const style = { fill: def?.color };
  const shape = def?.shape ?? "circle";
  if (shape === "square") return <rect className={cls} style={style} x={-r} y={-r} width={2 * r} height={2 * r} rx={3} />;
  if (shape === "diamond") return <rect className={cls} style={style} x={-r * 0.8} y={-r * 0.8} width={r * 1.6} height={r * 1.6} transform="rotate(45)" />;
  if (shape === "hexagon" || shape === "triangle") {
    const k = shape === "hexagon" ? 6 : 3;
    const pts = Array.from({ length: k }, (_, i) => { const a = (2 * Math.PI * i) / k - (k === 3 ? Math.PI / 2 : 0); return `${r * 1.1 * Math.cos(a)},${r * 1.1 * Math.sin(a)}`; }).join(" ");
    return <polygon className={cls} style={style} points={pts} />;
  }
  return <circle className={cls} style={style} r={r} />;
}

export function BloomGraph({ model, catalog, start, setStart, headingLevel = 3, seed }: {
  model: GraphModel; catalog: Catalog; start?: string; setStart: (id: string | undefined) => void;
  /** The selected object's heading, under the page's own. */ headingLevel?: 2 | 3;
  /** Objects to show instead of a starting object (a query's results), with the links between them. */
  seed?: { key: string; ids: string[] };
}) {
  const Heading = headingLevel === 2 ? "h2" : "h3";
  const stageDef = (id: string) => model.stages.find((x) => x.id === id);
  const typeName = (e: Entity) => model.typeName?.(e) ?? typeLabel(e.type);
  const first = useMemo(() => (start ? model.resolve?.(catalog, start) ?? catalog.byId.get(start) : undefined) ?? model.startObject(catalog), [model, catalog, start]);
  const nodes = useRef(new Map<string, Node>());
  const edges = useRef(new Map<string, Edge>());
  const sim = useRef<Simulation<Node, Edge> | null>(null);
  const [, setFrame] = useState(0);
  const [selected, setSelected] = useState<string | undefined>(first?.id);
  const [hover, setHover] = useState<string | undefined>();
  // The view (pan and zoom) is applied to the drawing directly while it moves, and kept in
  // state only when a gesture ends: a large graph is not redrawn for every pointer move.
  const [, setViewState] = useState({ x: 0, y: 0, k: 1 });
  const viewRef = useRef({ x: 0, y: 0, k: 1 });
  const stage = useRef<SVGGElement>(null);
  const viewTransform = (v: { x: number; y: number; k: number }) => `translate(${v.x},${v.y}) scale(${v.k})`;
  const applyView = (v: { x: number; y: number; k: number }) => {
    viewRef.current = v;
    stage.current?.setAttribute("transform", viewTransform(v));
  };
  const setView = (f: { x: number; y: number; k: number } | ((v: { x: number; y: number; k: number }) => { x: number; y: number; k: number })) => {
    const v = typeof f === "function" ? f(viewRef.current) : f;
    applyView(v);
    setViewState(v);
  };
  const commitView = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const settleView = () => {
    clearTimeout(commitView.current);
    commitView.current = setTimeout(() => setViewState(viewRef.current), 150);
  };
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  // Filters: what the graph shows of what it holds (the starting object always stays).
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set());
  // Link types hidden: their links, and what is reached only through them.
  const [hiddenKinds, setHiddenKinds] = useState<Set<string>>(new Set());
  const [stack, setStack] = useState("");
  const [app, setApp] = useState("");
  const [problems, setProblems] = useState(false);
  const [minDaily, setMinDaily] = useState(0);
  const [mark, setMark] = useState("");
  const [q, setQ] = useState("");
  const [note, setNote] = useState<string | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  // After a bloom, fit the view once the layout has settled (unless the person moved it).
  const fitWhenSettled = useRef(false);
  const W = 1100, H = 640;

  const redraw = useCallback(() => setFrame((f) => f + 1), []);
  // Each tick of the layout moves what is drawn directly (positions only); React draws again
  // only when what is shown changes.
  const nodeEls = useRef(new Map<string, SVGGElement>());
  const linkEls = useRef(new Map<string, { el: SVGLineElement; s: Node; t: Node; rt: number }>());
  const paint = useCallback(() => {
    for (const [id, el] of nodeEls.current) {
      const n = nodes.current.get(id);
      if (n) el.setAttribute("transform", `translate(${n.x ?? 0},${n.y ?? 0})`);
    }
    for (const { el, s, t, rt } of linkEls.current.values()) {
      const dx = (t.x ?? 0) - (s.x ?? 0), dy = (t.y ?? 0) - (s.y ?? 0), d = Math.hypot(dx, dy) || 1;
      el.setAttribute("x1", String(s.x ?? 0)); el.setAttribute("y1", String(s.y ?? 0));
      el.setAttribute("x2", String((t.x ?? 0) - (dx / d) * rt)); el.setAttribute("y2", String((t.y ?? 0) - (dy / d) * rt));
    }
  }, []);

  const restart = useCallback(() => {
    const list = [...nodes.current.values()];
    const links = [...edges.current.values()];
    const maxW = Math.max(1, ...list.map((n) => n.weight));
    if (!sim.current) {
      sim.current = forceSimulation<Node, Edge>()
        .force("charge", forceManyBody<Node>().strength(-260).distanceMax(420))
        // Stages left to right, as the data goes: collected, routed, stored, used.
        .force("x", forceX<Node>((n) => ((n.entity && model.xOf?.(n.entity)) ?? stageDef(n.stage)?.x ?? 0.5) * W).strength(0.12))
        .force("y", forceY<Node>(H / 2).strength(0.05))
        .on("tick", () => {
          if (fitWhenSettled.current && (sim.current?.alpha() ?? 1) < 0.08) { fitWhenSettled.current = false; fitRef.current(); }
          paint();
        });
    }
    sim.current.nodes(list);
    sim.current.force("link", forceLink<Node, Edge>(links).id((n) => n.id).distance((l) => ((l.source as Node).bundle || (l.target as Node).bundle ? 60 : 85)).strength(0.6));
    sim.current.force("collide", forceCollide<Node>((n) => radius(n, maxW, model.sizedStage) + 8));
    sim.current.alpha(0.8).restart();
    fitWhenSettled.current = true;
    // What is shown changed: draw it (the ticks then only move it).
    redraw();
  }, [redraw]);

  useEffect(() => () => { sim.current?.stop(); }, []);

  const node = (e: Entity, near?: Node, by?: string): Node => {
    let n = nodes.current.get(e.id);
    if (!n) {
      n = { id: e.id, entity: e, stage: model.stageOf(e) ?? model.stages[0].id, label: e.displayName ?? e.name, weight: model.weightOf(e), by,
        x: (near?.x ?? W / 2) + (Math.random() - 0.5) * 60, y: (near?.y ?? H / 2) + (Math.random() - 0.5) * 60 };
      nodes.current.set(e.id, n);
    }
    return n;
  };
  const link = (source: string, target: string, kind: string) => {
    const key = `${source}>${target}`;
    if (!edges.current.has(key) && nodes.current.has(source) && nodes.current.has(target)) edges.current.set(key, { key, source, target, kind });
  };

  const startId = first?.id;
  /** An object the filters let through. */
  const passesEntity = (e: Entity) =>
    !hiddenTypes.has(e.type)
    && (!stack || e.instance === stack)
    && (!app || (e.app ?? "") === app)
    && (!problems || (!!e.health?.status && e.health.status !== "ok"))
    && (!minDaily || model.stageOf(e) !== model.sizedStage || model.weightOf(e) >= minDaily);
  const passes = (n: Node) => {
    if (n.id === startId) return true;
    if (hidden.has(n.stage)) return false;
    if (n.bundle) return !hiddenTypes.has(n.bundle.type) && n.bundle.members.some(passesEntity);
    return !!n.entity && passesEntity(n.entity);
  };
  const filtersOn = hidden.size > 0 || hiddenTypes.size > 0 || hiddenKinds.size > 0 || !!stack || !!app || problems || minDaily > 0;
  const clearFilters = () => { setHidden(new Set()); setHiddenTypes(new Set()); setHiddenKinds(new Set()); setStack(""); setApp(""); setProblems(false); setMinDaily(0); setMark(""); };

  const expand = useCallback((id: string) => {
    const n = nodes.current.get(id);
    if (!n) return;
    if (nodes.current.size >= MAX_NODES) { setNote(`The graph holds ${MAX_NODES} objects at most: hide or fold some first.`); return; }
    setNote(null);
    if (n.bundle) {
      // Open a bundle: its first members join, the rest stay bundled.
      // Members that pass the filters first.
      n.bundle.members = [...n.bundle.members.filter((m) => passesEntity(m)), ...n.bundle.members.filter((m) => !passesEntity(m))];
      const take = n.bundle.members.slice(0, OPEN_AT_ONCE);
      for (const m of take) node(m, n, n.bundle.anchor);
      for (const l of n.bundle.links) if (take.some((m) => m.id === l.source || m.id === l.target)) link(l.source, l.target, l.kind);
      n.bundle.members = n.bundle.members.slice(OPEN_AT_ONCE);
      n.bundle.links = n.bundle.links.filter((l) => !take.some((m) => m.id === l.source || m.id === l.target));
      if (!n.bundle.members.length) {
        nodes.current.delete(id);
        for (const [k, e] of edges.current) if (e.key.includes(id)) edges.current.delete(k);
      } else n.label = `+${n.bundle.members.length.toLocaleString()} ${typeLabel(n.bundle.type as Entity["type"]).toLowerCase()}`;
      restart();
      return;
    }
    if (!n.entity) return;
    const { single, bundles } = bloomWith(model, catalog, id);
    for (const s of single) { node(s.entity, n, id); link(s.link.source, s.link.target, s.link.kind); }
    for (const b of bundles) {
      const shown = b.items.filter((i) => nodes.current.has(i.entity.id));
      const rest = b.items.filter((i) => !nodes.current.has(i.entity.id));
      for (const s of shown) link(s.link.source, s.link.target, s.link.kind);
      if (!rest.length) continue;
      const bid = `bundle:${id}:${b.type}`;
      const sample = rest[0].entity;
      nodes.current.set(bid, {
        id: bid, stage: model.stageOf(sample) ?? model.stages[0].id, weight: 0, by: id,
        label: `+${rest.length.toLocaleString()} ${typeLabel(b.type as Entity["type"]).toLowerCase()}`,
        bundle: { type: b.type, members: rest.map((r) => r.entity), links: rest.map((r) => r.link), anchor: id },
        x: (n.x ?? W / 2) + (Math.random() - 0.5) * 60, y: (n.y ?? H / 2) + (Math.random() - 0.5) * 60,
      });
      // The bundle sits on the side its members are: upstream or downstream of the object.
      if (rest[0].link.target === id) link(bid, id, rest[0].link.kind); else link(id, bid, rest[0].link.kind);
    }
    n.expanded = true;
    restart();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [catalog, restart, hiddenTypes, stack, app, problems, minDaily]);

  /** Fold: take away what this node brought in that nothing else holds. */
  const fold = useCallback((id: string) => {
    const n = nodes.current.get(id);
    if (!n) return;
    for (const [k, m] of nodes.current) {
      if (m.by !== id || k === selected) continue;
      const others = [...edges.current.values()].filter((e) => (e.source as Node).id === k || (e.target as Node).id === k || e.source === k || e.target === k)
        .some((e) => { const o = (e.source as Node).id === k || e.source === k ? (e.target as Node).id ?? e.target : (e.source as Node).id ?? e.source; return o !== id; });
      if (others && !m.bundle) continue;
      nodes.current.delete(k);
    }
    for (const [k, e] of edges.current) {
      const s = (e.source as Node).id ?? (e.source as string), t = (e.target as Node).id ?? (e.target as string);
      if (!nodes.current.has(s) || !nodes.current.has(t)) edges.current.delete(k);
    }
    n.expanded = false;
    restart();
  }, [restart, selected]);

  const hide = useCallback((id: string) => {
    nodes.current.delete(id);
    for (const [k, e] of edges.current) {
      const s = (e.source as Node).id ?? (e.source as string), t = (e.target as Node).id ?? (e.target as string);
      if (s === id || t === id) edges.current.delete(k);
    }
    setSelected(undefined);
    restart();
  }, [restart]);

  // Start (again) from one object, bloomed one hop.
  // Where the graph started (or a query's results): what the link filter reaches from.
  const roots = useRef<Set<string>>(new Set());
  const begin = useCallback((e: Entity) => {
    roots.current = new Set([e.id]);
    nodes.current.clear();
    edges.current.clear();
    const n = node(e);
    // Pinned where its stage is (a server on the left, an index in the middle).
    n.fx = ((model.xOf?.(e) ?? stageDef(n.stage)?.x ?? 0.5) * 0.8 + 0.1) * W; n.fy = H / 2;
    setSelected(e.id);
    setView({ x: 0, y: 0, k: 1 });
    expandRef.current(e.id);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  // Only a new starting object starts again: changing a filter keeps what was explored.
  const expandRef = useRef(expand);
  expandRef.current = expand;
  // A query's results: those objects, the links between them, nothing expanded yet.
  const seeded = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (seed) {
      if (seeded.current === seed.key) return;
      seeded.current = seed.key;
      nodes.current.clear();
      edges.current.clear();
      const ids = seed.ids.slice(0, MAX_NODES);
      const want = new Set(ids);
      for (const id of ids) { const e = model.resolve?.(catalog, id) ?? catalog.byId.get(id); if (e) node(e); }
      for (const id of ids) for (const nb of model.neighbours(catalog, id)) if (want.has(nb.entity.id)) link(nb.link.source, nb.link.target, nb.link.kind);
      roots.current = new Set(ids);
      setSelected(ids[0]);
      setView({ x: 0, y: 0, k: 1 });
      restart();
      return;
    }
    seeded.current = undefined;
    if (first) begin(first);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [first, begin, seed]);

  // --- pan, zoom and drag ------------------------------------------------------------------
  const toGraph = (clientX: number, clientY: number) => {
    const r = svg.current!.getBoundingClientRect();
    const sx = ((clientX - r.left) / r.width) * W, sy = ((clientY - r.top) / r.height) * H;
    const v = viewRef.current;
    return { x: (sx - v.x) / v.k, y: (sy - v.y) / v.k, sx, sy };
  };
  const drag = useRef<{ id?: string; x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null);
  const onDown = (e: React.PointerEvent, id?: string) => {
    e.stopPropagation();
    (e.currentTarget as Element).setPointerCapture?.(e.pointerId);
    const p = toGraph(e.clientX, e.clientY);
    drag.current = { id, x: p.sx, y: p.sy, vx: viewRef.current.x, vy: viewRef.current.y, moved: false };
  };
  const onMove = (e: React.PointerEvent) => {
    const d = drag.current;
    if (!d) return;
    const p = toGraph(e.clientX, e.clientY);
    if (Math.abs(p.sx - d.x) + Math.abs(p.sy - d.y) > 3) d.moved = true;
    if (d.id) {
      const n = nodes.current.get(d.id);
      if (n) { n.fx = p.x; n.fy = p.y; sim.current?.alphaTarget(0.2).restart(); }
    } else { fitWhenSettled.current = false; applyView({ ...viewRef.current, x: d.vx + (p.sx - d.x), y: d.vy + (p.sy - d.y) }); }
  };
  const onUp = () => {
    const d = drag.current;
    drag.current = null;
    sim.current?.alphaTarget(0);
    if (d && !d.id && d.moved) setViewState(viewRef.current);
    // A node dragged is pinned where it was left: draw it so.
    if (d?.id && d.moved) redraw();
    if (d?.id && !d.moved) setSelected(d.id);
  };
  const onWheel = (e: React.WheelEvent) => {
    e.preventDefault();
    fitWhenSettled.current = false;
    const p = toGraph(e.clientX, e.clientY);
    const v = viewRef.current;
    const k = Math.min(3, Math.max(0.25, v.k * (e.deltaY < 0 ? 1.15 : 1 / 1.15)));
    applyView({ k, x: p.sx - p.x * k, y: p.sy - p.y * k });
    settleView();
  };
  const zoom = (f: number) => setView((v) => {
    const k = Math.min(3, Math.max(0.25, v.k * f));
    return { k, x: W / 2 - ((W / 2 - v.x) / v.k) * k, y: H / 2 - ((H / 2 - v.y) / v.k) * k };
  });
  const fitRef = useRef<() => void>(() => undefined);
  const fit = () => {
    const list = [...nodes.current.values()].filter(passes);
    if (!list.length) return;
    const xs = list.map((n) => n.x ?? 0), ys = list.map((n) => n.y ?? 0);
    const [x0, x1, y0, y1] = [Math.min(...xs) - 60, Math.max(...xs) + 60, Math.min(...ys) - 40, Math.max(...ys) + 40];
    // Never larger than 1.4: a small graph stays at a readable size, not blown up.
    const k = Math.min(1.4, Math.max(0.25, Math.min(W / (x1 - x0), H / (y1 - y0))));
    setView({ k, x: W / 2 - ((x0 + x1) / 2) * k, y: H / 2 - ((y0 + y1) / 2) * k });
  };
  fitRef.current = fit;

  // --- drawing ------------------------------------------------------------------------------
  const all = [...nodes.current.values()];
  let list = all.filter(passes);
  let shown = new Set(list.map((n) => n.id));
  let links = [...edges.current.values()].filter((e) => shown.has((e.source as Node).id) && shown.has((e.target as Node).id));
  if (hiddenKinds.size) {
    // Only what can still be reached from where the graph started, over the links shown.
    links = links.filter((e) => !hiddenKinds.has(e.kind));
    const adj = new Map<string, string[]>();
    for (const e of links) {
      const a = (e.source as Node).id, b = (e.target as Node).id;
      const la = adj.get(a); if (la) la.push(b); else adj.set(a, [b]);
      const lb = adj.get(b); if (lb) lb.push(a); else adj.set(b, [a]);
    }
    const reach = new Set<string>();
    const queue = [...roots.current].filter((id) => shown.has(id));
    for (const id of queue) reach.add(id);
    while (queue.length) for (const nb of adj.get(queue.pop()!) ?? []) if (!reach.has(nb)) { reach.add(nb); queue.push(nb); }
    list = list.filter((n) => reach.has(n.id));
    shown = reach;
    links = links.filter((e) => reach.has((e.source as Node).id) && reach.has((e.target as Node).id));
  }
  const kindCounts = [...[...edges.current.values()].reduce((m, e) => m.set(e.kind, (m.get(e.kind) ?? 0) + 1), new Map<string, number>())].sort((a, b) => a[0].localeCompare(b[0]));
  const maxW = Math.max(1, ...list.map((n) => n.weight));
  // A bundle opened (or a node hidden) while hovered or focused is gone: not the focus.
  const focus = (hover && nodes.current.has(hover) ? hover : undefined) ?? selected;
  const near = new Set<string>(focus ? [focus] : []);
  if (focus) for (const e of links) { const s = (e.source as Node).id, t = (e.target as Node).id; if (s === focus) near.add(t); if (t === focus) near.add(s); }
  const sel = selected ? nodes.current.get(selected) : undefined;
  const matches = useMemo(() => model.startable(catalog, q), [model, catalog, q]);
  const typeCounts = [...all.reduce((m, n) => {
    const t = n.bundle ? n.bundle.type : n.entity!.type;
    return m.set(t, (m.get(t) ?? 0) + (n.bundle ? n.bundle.members.length : 1));
  }, new Map<string, number>())].sort((a, b) => typeLabel(a[0] as Entity["type"]).localeCompare(typeLabel(b[0] as Entity["type"])));
  const ents = all.flatMap((n) => (n.entity ? [n.entity] : n.bundle?.members ?? []));
  const stacks = [...new Set(ents.map((e) => e.instance))].sort();
  const apps = [...new Set(ents.map((e) => e.app ?? "").filter(Boolean))].sort();
  const marked = (n: Node) => !!mark.trim() && n.label.toLowerCase().includes(mark.trim().toLowerCase());
  const counts = model.stages.map((s) => [s.id, [...nodes.current.values()].filter((n) => n.stage === s.id).length] as const);

  const onKey = (e: React.KeyboardEvent, n: Node) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSelected(n.id); }
    else if (e.key === "+" || e.key === "=") { e.preventDefault(); expand(n.id); }
    else if (e.key === "-") { e.preventDefault(); fold(n.id); }
    else if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); hide(n.id); }
  };

  return (
    <div className="bloom">
      <div className="topo-toolbar">
        <span className="bloom-find">
          <input type="search" placeholder={model.searchHint ?? "Start from…"} value={q} onChange={(e) => setQ(e.target.value)} aria-label="Find an object to start from" />
          {matches.length > 0 && (
            <ul className="bloom-matches" role="listbox" aria-label="Objects to start from">
              {matches.map((m) => (
                <li key={m.id}><button type="button" role="option" aria-selected={false} onClick={() => { setQ(""); setStart(m.id); begin(m); }}>
                  {m.displayName ?? m.name} <span className="muted small">{typeName(m)}</span>
                </button></li>
              ))}
            </ul>
          )}
        </span>
        <button type="button" className="btn btn-small" onClick={() => first && begin(first)}>Start again</button>
        <button type="button" className="btn btn-small" onClick={fit}>Fit</button>
        <button type="button" className="btn btn-small" onClick={() => zoom(1.25)} aria-label="Zoom in">+</button>
        <button type="button" className="btn btn-small" onClick={() => zoom(0.8)} aria-label="Zoom out">−</button>
        <button type="button" className="btn btn-small" onClick={() => { for (const n of nodes.current.values()) { n.fx = undefined; n.fy = undefined; } sim.current?.alpha(0.5).restart(); }}>Release pins</button>
        <span className="bloom-legend" role="group" aria-label="Show stages">
          {counts.map(([s, n]) => (
            <label key={s} className="bloom-legend-item">
              <input type="checkbox" checked={!hidden.has(s)} onChange={(e) => setHidden((h) => { const x = new Set(h); if (e.target.checked) x.delete(s); else x.add(s); return x; })} />
              <svg width="16" height="16" viewBox="-9 -9 18 18" aria-hidden="true"><Shape def={stageDef(s)} r={7} /></svg>
              {stageDef(s)?.label} <span className="muted">{n}</span>
            </label>
          ))}
        </span>
      </div>
      <div className="topo-toolbar bloom-filters" role="group" aria-label="Filters">
        <details className="bloom-types">
          <summary className="btn btn-small">Types{hiddenTypes.size ? ` (${hiddenTypes.size} hidden)` : ""}</summary>
          <div className="bloom-types-list">
            {typeCounts.map(([t, n]) => (
              <label key={t}><input type="checkbox" checked={!hiddenTypes.has(t)}
                onChange={(e) => setHiddenTypes((h) => { const x = new Set(h); if (e.target.checked) x.delete(t); else x.add(t); return x; })} />
                {" "}{typeLabel(t as Entity["type"])} <span className="muted">{n.toLocaleString()}</span></label>
            ))}
            {!typeCounts.length && <span className="muted small">Nothing yet</span>}
          </div>
        </details>
        <details className="bloom-types">
          <summary className="btn btn-small">Links{hiddenKinds.size ? ` (${hiddenKinds.size} hidden)` : ""}</summary>
          <div className="bloom-types-list" role="group" aria-label="Link types shown">
            {kindCounts.map(([k, n]) => (
              <label key={k}><input type="checkbox" checked={!hiddenKinds.has(k)}
                onChange={(e) => setHiddenKinds((h) => { const x = new Set(h); if (e.target.checked) x.delete(k); else x.add(k); return x; })} />
                {" "}{k} <span className="muted">{n.toLocaleString()}</span></label>
            ))}
            {!kindCounts.length && <span className="muted small">Nothing yet</span>}
            {kindCounts.length > 1 && <p className="muted small">Objects reached only through a hidden link type are hidden too.</p>}
          </div>
        </details>
        {stacks.length > 1 && (
          <select aria-label="Stack" value={stack} onChange={(e) => setStack(e.target.value)}>
            <option value="">Every stack</option>
            {stacks.map((x) => <option key={x} value={x}>{catalog.bundle.instances.find((i) => i.id === x)?.name ?? x}</option>)}
          </select>
        )}
        {apps.length > 1 && (
          <select aria-label="App" value={app} onChange={(e) => setApp(e.target.value)}>
            <option value="">Any app</option>
            {apps.map((x) => <option key={x} value={x}>{x}</option>)}
          </select>
        )}
        {model.sizeFilter && (
          <select aria-label={model.sizeFilter.label} value={minDaily} onChange={(e) => setMinDaily(Number(e.target.value))}>
            <option value={0}>{model.sizeFilter.any}</option>
            {model.sizeFilter.values.map((v) => <option key={v} value={v}>{model.sizeFilter!.option(new Intl.NumberFormat(undefined, { notation: "compact" }).format(v))}</option>)}
          </select>
        )}
        <label className="sort"><input type="checkbox" checked={problems} onChange={(e) => setProblems(e.target.checked)} /> Only with health problems</label>
        <input type="search" className="bloom-mark" placeholder="Highlight…" value={mark} onChange={(e) => setMark(e.target.value)} aria-label="Highlight objects whose name contains" />
        <span className="muted small" role="status">{list.length.toLocaleString()} of {all.length.toLocaleString()} shown</span>
        {(filtersOn || mark) && <button type="button" className="link-btn small" onClick={clearFilters}>Clear filters</button>}
      </div>
      {note && <p className="notice small">{note}</p>}
      <div className="bloom-body">
        <svg ref={svg} className="bloom-svg" viewBox={`0 0 ${W} ${H}`} role="group" aria-label={`${model.name} graph: select an object, expand it to see what it connects to`}
          onPointerDown={(e) => onDown(e)} onPointerMove={onMove} onPointerUp={onUp} onPointerLeave={onUp} onWheel={onWheel}>
          <defs>
            <marker id="bloom-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" className="bloom-arrowhead" /></marker>
          </defs>
          <g ref={stage} transform={viewTransform(viewRef.current)}>
            {links.map((e) => {
              let s = e.source as Node, t = e.target as Node;
              // Arrows go the way data goes: a search reads an index, so the index → the search.
              if (model.reversed?.(e.kind)) [s, t] = [t, s];
              const rt = radius(t, maxW, model.sizedStage) + 3;
              const dx = (t.x ?? 0) - (s.x ?? 0), dy = (t.y ?? 0) - (s.y ?? 0), d = Math.hypot(dx, dy) || 1;
              const on = focus && (near.has(s.id) && near.has(t.id)) && (s.id === focus || t.id === focus);
              return (
                <line key={e.key} ref={(el) => { if (el) linkEls.current.set(e.key, { el, s, t, rt }); else linkEls.current.delete(e.key); }} x1={s.x} y1={s.y} x2={(t.x ?? 0) - (dx / d) * rt} y2={(t.y ?? 0) - (dy / d) * rt}
                  className={`bloom-link${on ? " on" : ""}${focus && !on ? " dim" : ""}${e.kind === "same machine" ? " same" : ""}`} markerEnd={e.kind === "same machine" ? undefined : "url(#bloom-arrow)"}>
                  <title>{`${s.label} → ${t.label} (${e.kind})`}</title>
                </line>
              );
            })}
            {list.map((n) => {
              const r = radius(n, maxW, model.sizedStage);
              const dim = mark.trim() ? !marked(n) && n.id !== selected : !!focus && !near.has(n.id);
              // Busy graphs: name the object in focus, its neighbours when few, bundles and the
              // largest stores; the rest on hover or focus.
              const label = n.id === selected || n.id === hover || list.length <= 30 || !!n.bundle || marked(n)
                || (near.has(n.id) && near.size <= 16) || ((model.sizedStage === "*" || n.stage === model.sizedStage) && n.weight >= maxW * 0.3);
              const name = n.bundle ? n.label : `${typeName(n.entity!)}: ${n.label}`;
              return (
                <g key={n.id} ref={(el) => { if (el) nodeEls.current.set(n.id, el); else nodeEls.current.delete(n.id); }} transform={`translate(${n.x ?? 0},${n.y ?? 0})`} tabIndex={0} role="button"
                  aria-label={`${name}${n.bundle ? ". Press plus to open" : n.expanded ? ", expanded" : ". Press plus to expand"}`}
                  aria-pressed={n.id === selected}
                  className={`bloom-node${n.id === selected ? " selected" : ""}${dim ? " dim" : ""}${n.fx != null ? " pinned" : ""}`}
                  onPointerDown={(e) => onDown(e, n.id)} onDoubleClick={(e) => { e.stopPropagation(); expand(n.id); }}
                  onPointerEnter={() => setHover(n.id)} onPointerLeave={() => setHover(undefined)}
                  onFocus={() => setHover(n.id)} onBlur={() => setHover(undefined)} onKeyDown={(e) => onKey(e, n)}>
                  <title>{`${name}${n.entity && model.weightText(n.entity) ? ` · ${model.weightText(n.entity)}` : ""}`}</title>
                  <Shape def={stageDef(n.stage)} r={r} bundle={!!n.bundle} />
                  {n.bundle && <text className="bloom-bundle-count" textAnchor="middle" dy="4">{n.bundle.members.length > 99 ? "99+" : n.bundle.members.length}</text>}
                  {!n.bundle && !n.expanded && <circle className="bloom-more" cx={r * 0.8} cy={-r * 0.8} r={3} />}
                  {label && <text className="bloom-label" x={r + 4} y={4}>{short(n.label, 28)}</text>}
                </g>
              );
            })}
          </g>
        </svg>
        <aside className="bloom-panel" aria-label="Selected object">
          {sel ? (
            <>
              <span className="type-badge">{sel.bundle ? "Bundle" : typeName(sel.entity!)}</span>
              <Heading className="bloom-title">{sel.bundle ? sel.label : sel.entity!.displayName ?? sel.entity!.name}</Heading>
              <p className="small muted">{stageDef(sel.stage)?.label}{sel.entity && model.weightText(sel.entity) ? ` · ${model.weightText(sel.entity)}` : ""}{sel.entity?.instance ? ` · ${sel.entity.instance}` : ""}</p>
              <div className="bloom-actions">
                <button type="button" className="btn btn-small btn-primary" onClick={() => expand(sel.id)} disabled={!!sel.expanded && !sel.bundle}>
                  {sel.bundle ? `Open ${Math.min(OPEN_AT_ONCE, sel.bundle.members.length)}` : sel.expanded ? "Expanded" : "Expand"}
                </button>
                {sel.expanded && <button type="button" className="btn btn-small" onClick={() => fold(sel.id)}>Fold</button>}
                <button type="button" className="btn btn-small" onClick={() => hide(sel.id)}>Hide</button>
                {sel.entity && <button type="button" className="btn btn-small" onClick={() => { setStart(sel.id); begin(sel.entity!); }}>Start here</button>}
              </div>
              {sel.entity && <p className="small"><Link to={model.pageOf?.(sel.entity) ?? entityPath(sel.entity.id)}>Open its page</Link></p>}
              {sel.entity && <Neighbours model={model} catalog={catalog} id={sel.entity.id} />}
              {sel.entity && <NodeProperties key={sel.entity.id} catalog={catalog} entity={sel.entity} />}
              {sel.bundle && <p className="small muted">The largest first: {sel.bundle.members.slice(0, 5).map((m) => m.displayName ?? m.name).join(", ")}{sel.bundle.members.length > 5 ? "…" : ""}</p>}
            </>
          ) : <p className="muted small">Select an object in the graph.</p>}
          <p className="small muted bloom-help">Double-click or <kbd>+</kbd> to expand, <kbd>−</kbd> to fold, <kbd>Delete</kbd> to hide. Drag a node to pin it, drag the background to pan, scroll to zoom. Arrows go the way the data goes.</p>
        </aside>
      </div>
    </div>
  );
}

/** An object or a list of objects: shown under its name, the panel's whole width. */
const nested = (v: unknown) => typeof v === "object" && v !== null && (!Array.isArray(v) || v.some((x) => typeof x === "object" && x !== null));

/** The selected object's properties, formatted as on its own page (units, dates, links to
 * objects it names), with what was measured about it. Long lists stay folded. */
function NodeProperties({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const props = { ...((entity.properties ?? {}) as Record<string, unknown>) };
  const observed = props.observed as Record<string, unknown> | undefined;
  delete props.observed;
  const series = observed?.dailyEvents as { start: string; counts: number[] } | undefined;
  const facts: [string, ReactNode][] = [
    ["Instance", catalog.bundle.instances.find((i) => i.id === entity.instance)?.name ?? entity.instance],
    ...(entity.app ? [["App", entity.app] as [string, ReactNode]] : []),
    ...(entity.owner ? [["Owner", entity.owner] as [string, ReactNode]] : []),
    ...(entity.disabled ? [["Enabled", "No"] as [string, ReactNode]] : []),
    ...(entity.health?.status && entity.health.status !== "ok"
      ? [["Health", <span key="h" className={`status-label status-${entity.health.status}`}>{entity.health.checks?.map((c) => c.message).join("; ") || entity.health.status}</span>] as [string, ReactNode]]
      : []),
    ...(entity.description ? [["Description", entity.description] as [string, ReactNode]] : []),
  ];
  const entries = Object.entries(props).filter(([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && !v.length));
  const measured = Object.entries(observed ?? {}).filter(([k]) => k !== "dailyEvents");
  return (
    <PropContext.Provider value={{ catalog, entity }}>
      <dl className="bloom-facts">
        {facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
      </dl>
      {series && <Sparkline series={series} width={240} height={34} label={`Daily events for ${entity.name}`} />}
      {entries.length > 0 && (
        <details className="bloom-props" open={entries.length <= 12}>
          <summary className="small">Properties <span className="muted">({entries.length})</span></summary>
          <dl className="bloom-facts">
            {entries.map(([k, v]) => <div key={k} className={nested(v) ? "wide" : undefined}><dt title={k}>{propLabel(k)}</dt><dd><PropValue value={v} name={k} /></dd></div>)}
          </dl>
        </details>
      )}
      {measured.length > 0 && (
        <details className="bloom-props" open={measured.length <= 6}>
          <summary className="small">Observed <span className="muted">({measured.length})</span></summary>
          <dl className="bloom-facts">
            {measured.map(([k, v]) => <div key={k} className={nested(v) ? "wide" : undefined}><dt title={k}>{propLabel(k)}</dt><dd><PropValue value={v} name={k} /></dd></div>)}
          </dl>
        </details>
      )}
    </PropContext.Provider>
  );
}

function Neighbours({ model, catalog, id }: { model: GraphModel; catalog: Catalog; id: string }) {
  const by = useMemo(() => {
    const m = new Map<string, number>();
    for (const n of model.neighbours(catalog, id)) m.set(n.entity.type, (m.get(n.entity.type) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [model, catalog, id]);
  if (!by.length) return <p className="small muted">Nothing connects to it here.</p>;
  return (
    <ul className="small bloom-neighbours">
      {by.map(([t, n]) => <li key={t}>{typeLabel(t as Entity["type"])} <span className="muted">{n.toLocaleString()}</span></li>)}
    </ul>
  );
}
