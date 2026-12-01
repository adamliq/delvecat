/**
 * An interactive data flow graph that blooms out from one object: select a node to see
 * what it is, expand it (double-click, the Expand button or "+") to bring in its
 * neighbours, open a bundle ("+214 hosts") for its members, drag to arrange (and pin),
 * pan and zoom. Large fan-outs arrive as bundles so the graph stays readable.
 */
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type Simulation, type SimulationLinkDatum, type SimulationNodeDatum } from "d3-force";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { bloomWith, typeInitials, type GraphModel, type StageDef } from "../lib/graphModel";
import { matchStack } from "../lib/stacks";
import { shortestPath } from "../lib/graphPath";
import { downloadPng, downloadSvg } from "../lib/svgExport";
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
/** More arrows than this into one object go mid-link. */
const BUSY_ARROWS = 8;
const MAX_NODES = 400;
const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
/** Rings around objects imported from elsewhere (those built here have none), one style per source. */
const STACK_RINGS = ["5 3", "1.5 2.5", "8 3 2 3", "3 3"];
type Box = [number, number, number, number];
const overlaps = (a: Box, b: Box) => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];
/** Whether a line from (x1, y1) to (x2, y2) crosses a box (Liang-Barsky). */
function crosses(b: Box, x1: number, y1: number, x2: number, y2: number): boolean {
  let t0 = 0, t1 = 1;
  const dx = x2 - x1, dy = y2 - y1;
  for (const [p, q] of [[-dx, x1 - b[0]], [dx, b[2] - x1], [-dy, y1 - b[1]], [dy, b[3] - y1]]) {
    if (p === 0) { if (q < 0) return false; continue; }
    const r = q / p;
    if (p < 0) { if (r > t1) return false; if (r > t0) t0 = r; } else { if (r < t0) return false; if (r < t1) t1 = r; }
  }
  return true;
}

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
  // The view's settings are kept in the page address (g…), so a link shares the same view.
  const [params, setParams] = useSearchParams();
  const listParam = (k: string) => new Set((params.get(k) ?? "").split(",").filter(Boolean));
  const [hidden, setHidden] = useState<Set<string>>(() => listParam("gstages"));
  // Filters: what the graph shows of what it holds (the starting object always stays).
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(() => listParam("gtypes"));
  // Link types hidden: their links, and what is reached only through them.
  const [hiddenKinds, setHiddenKinds] = useState<Set<string>>(() => listParam("glinks"));
  const [stack, setStack] = useState(() => params.get("gstack") ?? "");
  const [app, setApp] = useState(() => params.get("gapp") ?? "");
  const [problems, setProblems] = useState(() => params.get("gissues") === "1");
  const [minDaily, setMinDaily] = useState(() => Number(params.get("gmin")) || 0);
  const [mark, setMark] = useState(() => params.get("gmark") ?? "");
  // A machine's roles (its host, forwarder, deployment client) drawn as one object.
  const [grouped, setGrouped] = useState(() => params.get("ggroup") === "1");
  useEffect(() => {
    const want: Record<string, string> = {
      gstages: [...hidden].join(","), gtypes: [...hiddenTypes].join(","), glinks: [...hiddenKinds].join(","),
      gstack: stack, gapp: app, gissues: problems ? "1" : "", gmin: minDaily ? String(minDaily) : "", gmark: mark, ggroup: grouped ? "1" : "",
    };
    if (Object.entries(want).every(([k, v]) => (params.get(k) ?? "") === v)) return;
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      for (const [k, v] of Object.entries(want)) if (v) next.set(k, v); else next.delete(k);
      return next;
    }, { replace: true });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hidden, hiddenTypes, hiddenKinds, stack, app, problems, minDaily, mark, grouped]);
  // How the selected object is connected to another: the path found, drawn and marked.
  const [pathQ, setPathQ] = useState("");
  const [path, setPath] = useState<{ ids: Set<string>; keys: Set<string>; names: string[] } | null>(null);
  const [pathNote, setPathNote] = useState<string | null>(null);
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
  const linkEls = useRef(new Map<string, { el: SVGLineElement | SVGPolylineElement; s: Node; t: Node; rt: number }>());
  const labelEls = useRef(new Map<string, SVGTextElement>());
  // What is drawn now, for placing labels once the layout settles.
  const drawn = useRef<{ list: Node[]; links: Edge[]; r: Map<string, number>; keep: Set<string>; prio: Set<string> }>({ list: [], links: [], r: new Map(), keep: new Set(), prio: new Set() });
  const widths = useRef(new Map<string, number>());
  const needPlace = useRef(true);
  /** Each label to the side of its object with the most room (right, left, below, above):
   * clear of other objects and labels, and of links where it can. A label with no room is
   * shown on hover only. The object in focus keeps its label. */
  const placeLabels = useCallback(() => {
    const { list, links, r, keep, prio } = drawn.current;
    // What a label could cover, in cells of a grid, so each looks only at what is near.
    const CELL = 80;
    const grid = new Map<string, { box: Box; kind: "node" | "label" | "link"; id?: string; seg?: [number, number, number, number] }[]>();
    const add = (box: Box, item: { box: Box; kind: "node" | "label" | "link"; id?: string; seg?: [number, number, number, number] }) => {
      for (let gx = Math.floor(box[0] / CELL); gx <= Math.floor(box[2] / CELL); gx++)
        for (let gy = Math.floor(box[1] / CELL); gy <= Math.floor(box[3] / CELL); gy++) {
          const k = `${gx},${gy}`; const l = grid.get(k); if (l) l.push(item); else grid.set(k, [item]);
        }
    };
    for (const n of list) { const k = r.get(n.id) ?? 9, x = n.x ?? 0, y = n.y ?? 0; const box: Box = [x - k, y - k, x + k, y + k]; add(box, { box, kind: "node", id: n.id }); }
    for (const e of links) {
      const a = e.source as Node, b = e.target as Node;
      const seg: [number, number, number, number] = [a.x ?? 0, a.y ?? 0, b.x ?? 0, b.y ?? 0];
      const box: Box = [Math.min(seg[0], seg[2]), Math.min(seg[1], seg[3]), Math.max(seg[0], seg[2]), Math.max(seg[1], seg[3])];
      // A long link spans many cells: only its own are filled.
      if ((box[2] - box[0]) / CELL * ((box[3] - box[1]) / CELL) > 400) continue;
      add(box, { box, kind: "link", seg });
    }
    const near = (box: Box) => {
      const seen = new Set<object>(), out: { box: Box; kind: string; id?: string; seg?: [number, number, number, number] }[] = [];
      for (let gx = Math.floor(box[0] / CELL); gx <= Math.floor(box[2] / CELL); gx++)
        for (let gy = Math.floor(box[1] / CELL); gy <= Math.floor(box[3] / CELL); gy++)
          for (const it of grid.get(`${gx},${gy}`) ?? []) if (!seen.has(it)) { seen.add(it); out.push(it); }
      return out;
    };
    const order = list.filter((n) => labelEls.current.has(n.id)).sort((a, b) => Number(keep.has(b.id)) - Number(keep.has(a.id)) || Number(prio.has(b.id)) - Number(prio.has(a.id)) || b.weight - a.weight);
    for (const n of order) {
      const el = labelEls.current.get(n.id)!;
      const text = el.textContent ?? "";
      let w = widths.current.get(text);
      if (w === undefined) { w = el.getComputedTextLength() || text.length * 6.2; widths.current.set(text, w); }
      const k = r.get(n.id) ?? 9, x = n.x ?? 0, y = n.y ?? 0;
      const sides: [number, number, string, Box][] = [
        [k + 4, 4, "start", [x + k + 4, y - 9, x + k + 4 + w, y + 4]],
        [-k - 4, 4, "end", [x - k - 4 - w, y - 9, x - k - 4, y + 4]],
        [0, k + 13, "middle", [x - w / 2, y + k + 3, x + w / 2, y + k + 15]],
        [0, -k - 5, "middle", [x - w / 2, y - k - 15, x + w / 2, y - k - 3]],
        // Then a little higher or lower, to the side.
        [k + 4, -k - 2, "start", [x + k + 4, y - k - 15, x + k + 4 + w, y - k - 2]],
        [k + 4, k + 11, "start", [x + k + 4, y + k - 2, x + k + 4 + w, y + k + 11]],
        [-k - 4, -k - 2, "end", [x - k - 4 - w, y - k - 15, x - k - 4, y - k - 2]],
        [-k - 4, k + 11, "end", [x - k - 4 - w, y + k - 2, x - k - 4, y + k + 11]],
        [0, k + 27, "middle", [x - w / 2, y + k + 17, x + w / 2, y + k + 29]],
      ];
      let best = sides[0], score = Infinity;
      for (const [i, side] of sides.entries()) {
        // The four sides first: a label off a corner is less clearly the object's.
        let sc = i < 4 ? 0 : 2;
        // With a little room between labels (the box is a shade smaller than the text).
        const padded: Box = [side[3][0] - 2, side[3][1] - 2, side[3][2] + 2, side[3][3] + 2];
        for (const it of near(padded)) {
          if (it.kind === "node") { if (it.id !== n.id && overlaps(side[3], it.box)) sc += 10; }
          else if (it.kind === "label") { if (overlaps(padded, it.box)) sc += 10; }
          // A label across several links is hard to read: four or more and it waits for hover.
          else if (overlaps(side[3], it.box) && crosses(side[3], ...it.seg!)) sc += 3;
        }
        if (sc < score) { score = sc; best = side; }
        if (sc === 0) break;
      }
      const off = score >= 10 && !keep.has(n.id);
      el.setAttribute("x", String(best[0])); el.setAttribute("y", String(best[1])); el.setAttribute("text-anchor", best[2]);
      el.classList.toggle("bloom-label-off", off);
      if (!off) add(best[3], { box: best[3], kind: "label" });
    }
  }, []);
  const paint = useCallback(() => {
    for (const [id, el] of nodeEls.current) {
      const n = nodes.current.get(id);
      if (n) el.setAttribute("transform", `translate(${n.x ?? 0},${n.y ?? 0})`);
    }
    for (const { el, s, t, rt } of linkEls.current.values()) {
      const dx = (t.x ?? 0) - (s.x ?? 0), dy = (t.y ?? 0) - (s.y ?? 0), d = Math.hypot(dx, dy) || 1;
      const x1 = s.x ?? 0, y1 = s.y ?? 0, x2 = (t.x ?? 0) - (dx / d) * rt, y2 = (t.y ?? 0) - (dy / d) * rt;
      if (el instanceof SVGPolylineElement) el.setAttribute("points", `${x1},${y1} ${(x1 + x2) / 2},${(y1 + y2) / 2} ${x2},${y2}`);
      else { el.setAttribute("x1", String(x1)); el.setAttribute("y1", String(y1)); el.setAttribute("x2", String(x2)); el.setAttribute("y2", String(y2)); }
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
          const alpha = sim.current?.alpha() ?? 1;
          paint();
          if (needPlace.current && alpha < 0.05) { needPlace.current = false; placeLabels(); }
          if (fitWhenSettled.current && alpha < 0.05) { fitWhenSettled.current = false; fitRef.current(); }
        });
    }
    sim.current.nodes(list);
    sim.current.force("link", forceLink<Node, Edge>(links).id((n) => n.id).distance((l) => ((l.source as Node).bundle || (l.target as Node).bundle ? 60 : 85)).strength(0.6));
    sim.current.force("collide", forceCollide<Node>((n) => radius(n, maxW, model.sizedStage) + 8));
    sim.current.alpha(0.8).restart();
    fitWhenSettled.current = true;
    needPlace.current = true;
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
    setPath(null); setPathNote(null);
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
    if (d?.id && d.moved) needPlace.current = true;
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
    const { list, r } = drawn.current;
    if (!list.length) return;
    // The objects and the labels shown beside them.
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    for (const n of list) {
      const x = n.x ?? 0, y = n.y ?? 0, k = r.get(n.id) ?? 9;
      x0 = Math.min(x0, x - k); x1 = Math.max(x1, x + k); y0 = Math.min(y0, y - k); y1 = Math.max(y1, y + k);
      const el = labelEls.current.get(n.id);
      if (el && !el.classList.contains("bloom-label-off")) {
        const b = el.getBBox();
        x0 = Math.min(x0, x + b.x); x1 = Math.max(x1, x + b.x + b.width); y0 = Math.min(y0, y + b.y); y1 = Math.max(y1, y + b.y + b.height);
      }
    }
    x0 -= 24; x1 += 24; y0 -= 24; y1 += 24;
    // Up to 1.7: a small graph fills the space, still at a size that reads as a graph.
    const k = Math.min(1.7, Math.max(0.25, Math.min(W / (x1 - x0), H / (y1 - y0))));
    setView({ k, x: W / 2 - ((x0 + x1) / 2) * k, y: H / 2 - ((y0 + y1) / 2) * k });
  };
  fitRef.current = fit;

  // --- drawing ------------------------------------------------------------------------------
  const all = [...nodes.current.values()];
  let list = all;
  let links = [...edges.current.values()];
  // Filters keep relationships whole: an object that passes is shown when it can still be
  // reached from where the graph started (over link types not hidden); an object a filter
  // hides but that joins a shown object to the start stays, greyed, so nothing floats
  // unconnected. Paths through objects that pass are preferred.
  const context = new Set<string>();
  let unreachable = 0;
  if (filtersOn) {
    const passing = new Set(all.filter(passes).map((n) => n.id));
    links = links.filter((e) => !hiddenKinds.has(e.kind));
    const adj = new Map<string, string[]>();
    for (const e of links) {
      const a = (e.source as Node).id, b = (e.target as Node).id;
      const la = adj.get(a); if (la) la.push(b); else adj.set(a, [b]);
      const lb = adj.get(b); if (lb) lb.push(a); else adj.set(b, [a]);
    }
    // Fewest hidden objects on the way (0-1 search: a hidden object costs 1, a shown one 0).
    const cost = new Map<string, number>(), parent = new Map<string, string>();
    let now = [...roots.current].filter((id) => nodes.current.has(id));
    for (const id of now) cost.set(id, 0);
    for (let c = 0; now.length; c++) {
      const next: string[] = [];
      for (let i = 0; i < now.length; i++) {
        const id = now[i];
        if (cost.get(id) !== c) continue;
        for (const nb of adj.get(id) ?? []) {
          const nc = c + (passing.has(nb) ? 0 : 1);
          if (cost.has(nb) && cost.get(nb)! <= nc) continue;
          cost.set(nb, nc); parent.set(nb, id);
          if (nc === c) now.push(nb); else next.push(nb);
        }
      }
      now = next;
    }
    const keep = new Set<string>();
    for (const id of passing) {
      if (!cost.has(id)) { unreachable++; continue; }
      keep.add(id);
      for (let p = parent.get(id); p && !keep.has(p) && !context.has(p); p = parent.get(p)) {
        if (passing.has(p)) keep.add(p); else context.add(p);
      }
    }
    list = all.filter((n) => keep.has(n.id) || context.has(n.id));
    const drawnIds = new Set(list.map((n) => n.id));
    links = links.filter((e) => drawnIds.has((e.source as Node).id) && drawnIds.has((e.target as Node).id));
  }
  // A machine's roles drawn as one (where the graph started, else its host): their links go
  // to it, and its panel lists them.
  const repOf = new Map<string, string>();
  const membersOf = new Map<string, Node[]>();
  if (grouped && model.sameMachine) {
    const ids = new Set(list.map((n) => n.id));
    for (const n of list) {
      if (!n.entity || repOf.has(n.id)) continue;
      const others = model.sameMachine(catalog, n.id).filter((id) => ids.has(id) && !repOf.has(id));
      if (!others.length) continue;
      const group = [n, ...others.map((id) => nodes.current.get(id)!)];
      const rep = group.find((m) => m.id === startId) ?? group.find((m) => m.entity?.type === "host") ?? n;
      for (const m of group) repOf.set(m.id, rep.id);
      membersOf.set(rep.id, group);
    }
    if (repOf.size) {
      list = list.filter((n) => (repOf.get(n.id) ?? n.id) === n.id);
      const seen = new Set<string>();
      const merged: Edge[] = [];
      for (const e of links) {
        const a = (e.source as Node).id, b = (e.target as Node).id;
        const s = repOf.get(a) ?? a, t = repOf.get(b) ?? b;
        if (s === t || seen.has(`${s}>${t}`)) continue;
        seen.add(`${s}>${t}`);
        merged.push(s === a && t === b ? e : { key: `${s}>${t}`, kind: e.kind, source: nodes.current.get(s)!, target: nodes.current.get(t)! });
      }
      links = merged;
    }
  }
  const shownId = (id: string | undefined) => (id ? repOf.get(id) ?? id : undefined);
  const kindCounts = [...[...edges.current.values()].reduce((m, e) => m.set(e.kind, (m.get(e.kind) ?? 0) + 1), new Map<string, number>())].sort((a, b) => a[0].localeCompare(b[0]));
  const maxW = Math.max(1, ...list.map((n) => n.weight));
  // A bundle opened (or a node hidden) while hovered or focused is gone: not the focus.
  const focus = shownId((hover && nodes.current.has(hover) ? hover : undefined) ?? selected);
  const selShown = shownId(selected);
  const near = new Set<string>(focus ? [focus] : []);
  if (focus) for (const e of links) { const s = (e.source as Node).id, t = (e.target as Node).id; if (s === focus) near.add(t); if (t === focus) near.add(s); }
  const sel = selected ? nodes.current.get(selected) : undefined;
  const matches = useMemo(() => model.startable(catalog, q), [model, catalog, q]);
  const pathMatches = useMemo(() => model.startable(catalog, pathQ), [model, catalog, pathQ]);
  /** Draw the shortest path from the selected object to another, and mark it. */
  const findPath = (from: Entity, to: Entity) => {
    setPathQ(""); setPathNote("Looking for a path…"); setPath(null);
    setTimeout(() => {
      const r = shortestPath(model, catalog, from.id, to.id);
      if (!r.found) {
        setPathNote(r.reason === "limit"
          ? `Stopped: the search looked at too many objects before the two met. Try objects that are fewer links apart.`
          : `${to.displayName ?? to.name} is not connected to ${from.displayName ?? from.name} within ${r.maxLinks} links.`);
        return;
      }
      const missing = r.objects.filter((o) => !nodes.current.has(o.id)).length;
      if (nodes.current.size + missing > MAX_NODES) { setPathNote(`The graph holds ${MAX_NODES} objects at most: hide or fold some first.`); return; }
      let prev = nodes.current.get(from.id);
      for (const o of r.objects) prev = node(o, prev, from.id);
      for (const l of r.links) link(l.source, l.target, l.kind);
      setPath({ ids: new Set(r.objects.map((o) => o.id)), keys: new Set(r.links.map((l) => `${l.source}>${l.target}`)), names: r.objects.map((o) => o.displayName ?? o.name) });
      setPathNote(null);
      restart();
    }, 10);
  };
  const typeCounts = [...all.reduce((m, n) => {
    const t = n.bundle ? n.bundle.type : n.entity!.type;
    return m.set(t, (m.get(t) ?? 0) + (n.bundle ? n.bundle.members.length : 1));
  }, new Map<string, number>())].sort((a, b) => typeLabel(a[0] as Entity["type"]).localeCompare(typeLabel(b[0] as Entity["type"])));
  const ents = all.flatMap((n) => (n.entity ? [n.entity] : n.bundle?.members ?? []));
  const stacks = [...new Set(ents.map((e) => e.instance))].sort();
  const apps = [...new Set(ents.map((e) => e.app ?? "").filter(Boolean))].sort();
  const marked = (n: Node) => !!mark.trim() && n.label.toLowerCase().includes(mark.trim().toLowerCase());
  // Objects in a bundle count one by one; with filters on, a bundle counts the members
  // that pass them.
  const members = (n: Node) => (n.bundle ? (filtersOn ? n.bundle.members.filter(passesEntity).length : n.bundle.members.length) : 1);
  const shownCount = (n: Node) => (context.has(n.id) ? 0 : members(n));
  const counts = model.stages.map((s) => {
    const held = all.filter((n) => n.stage === s.id).reduce((t, n) => t + (n.bundle ? n.bundle.members.length : 1), 0);
    const shown = list.filter((n) => n.stage === s.id).reduce((t, n) => t + shownCount(n), 0);
    return [s.id, held, shown] as const;
  });
  // Objects of one name told apart by their type; a machine by its roles.
  const sameName = new Map<string, number>();
  for (const n of list) if (!n.bundle) sameName.set(n.label, (sameName.get(n.label) ?? 0) + 1);
  const labelOf = (n: Node) => {
    if (n.bundle && filtersOn) {
      const pass = members(n), total = n.bundle.members.length;
      if (pass < total) return `+${pass.toLocaleString()} of ${total.toLocaleString()} ${typeLabel(n.bundle.type as Entity["type"]).toLowerCase()}`;
    }
    const g = membersOf.get(n.id);
    if (g) return `${short(n.label, 24)} (${g.length} roles)`;
    return !n.bundle && (sameName.get(n.label) ?? 0) > 1 ? `${short(n.label, 24)} · ${typeName(n.entity!)}` : short(n.label, 28);
  };
  // Stacks: rings only when objects of an imported stack are shown.
  const instanceById = useMemo(() => new Map(catalog.bundle.instances.map((i) => [i.id, i])), [catalog]);
  const stackOfNode = (n: Node) => (n.entity ? matchStack(instanceById.get(n.entity.instance)) : undefined);
  const ringKeys = [...new Map(list.map(stackOfNode).filter((x): x is { key: string; name: string } => !!x && !!x.key).map((x) => [x.key, x.name]))].sort((a, b) => a[1].localeCompare(b[1]));
  const ringOf = new Map(ringKeys.map(([k], i) => [k, STACK_RINGS[i % STACK_RINGS.length]]));
  const hasSame = links.some((e) => e.kind === "same machine");
  // Arrows into each object (the way they are drawn).
  const arrowsInto = new Map<string, number>();
  for (const e of links) {
    if (e.kind === "same machine") continue;
    const t = model.reversed?.(e.kind) ? (e.source as Node).id : (e.target as Node).id;
    arrowsInto.set(t, (arrowsInto.get(t) ?? 0) + 1);
  }
  const badges = model.badgeOf ? list.filter((n) => n.entity && model.badgeOf!(n.entity)).length : 0;
  const radii = new Map(list.map((n) => [n.id, radius(n, maxW, model.sizedStage)]));
  // Labels keep clear of the rings around an object too.
  const outer = new Map(list.map((n) => [n.id, radii.get(n.id)! + (n.entity && ringOf.has(stackOfNode(n)?.key ?? "") ? 9.5 : membersOf.has(n.id) ? 6 : 0)]));
  // Every object is named where there is room. First: the object in focus, its neighbours
  // when few, bundles, highlighted objects and the most connected; then the rest by size. A
  // label with no room shows on hover; the selected object always keeps its own.
  const nearSel = new Set<string>(selShown ? [selShown] : []);
  if (selShown) for (const e of links) { const a = (e.source as Node).id, b = (e.target as Node).id; if (a === selShown) nearSel.add(b); if (b === selShown) nearSel.add(a); }
  const prio = new Set(list.filter((n) => !context.has(n.id)).filter((n) => n.id === selShown || list.length <= 30 || !!n.bundle || marked(n)
    || (nearSel.has(n.id) && nearSel.size <= 16) || ((model.sizedStage === "*" || n.stage === model.sizedStage) && n.weight >= maxW * 0.3)).map((n) => n.id));
  drawn.current = { list, links, r: outer, keep: new Set(selShown ? [selShown] : []), prio };
  // Labels follow what is drawn: placed again once the layout is still, when what is shown,
  // where, or which labels changed (not on hover).
  const placedFor = useRef("");
  useEffect(() => {
    if ((sim.current?.alpha() ?? 0) >= 0.05) return;
    const sig = `${selShown}|${mark}|${[...prio].join()}|${links.length}|${[...labelEls.current.keys()].join()}|${list.map((n) => `${n.id}@${Math.round(n.x ?? 0)},${Math.round(n.y ?? 0)}`).join()}`;
    if (sig === placedFor.current) return;
    placedFor.current = sig;
    placeLabels();
  });
  const expandShown = (id: string) => { for (const m of membersOf.get(id) ?? [nodes.current.get(id)!]) if (m) expand(m.id); };

  const onKey = (e: React.KeyboardEvent, n: Node) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSelected(n.id); }
    else if (e.key === "+" || e.key === "=") { e.preventDefault(); expandShown(n.id); }
    else if (e.key === "-") { e.preventDefault(); fold(n.id); }
    else if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); hide(n.id); }
    else if (e.key.startsWith("Arrow")) {
      // To the nearest object that way: its linked objects first.
      e.preventDefault();
      const [ux, uy] = ({ ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] } as Record<string, [number, number]>)[e.key] ?? [0, 0];
      const linked = new Set<string>();
      for (const l of drawn.current.links) { const a = (l.source as Node).id, b = (l.target as Node).id; if (a === n.id) linked.add(b); if (b === n.id) linked.add(a); }
      let best: Node | undefined, score = Infinity;
      for (const m of drawn.current.list) {
        if (m.id === n.id) continue;
        const dx = (m.x ?? 0) - (n.x ?? 0), dy = (m.y ?? 0) - (n.y ?? 0), d = Math.hypot(dx, dy) || 1;
        const along = (dx * ux + dy * uy) / d;
        if (along < 0.5) continue; // within 60 degrees of the arrow's way
        const sc = d * (2 - along) * (linked.has(m.id) ? 0.6 : 1);
        if (sc < score) { score = sc; best = m; }
      }
      if (best) nodeEls.current.get(best.id)?.focus();
    }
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
        <button type="button" className="btn btn-small" onClick={() => svg.current && downloadSvg(svg.current, `delvecat-${model.name.toLowerCase().replace(/\s+/g, "-")}-graph`)} aria-label="Download the graph as SVG">SVG</button>
        <button type="button" className="btn btn-small" onClick={() => { if (svg.current) downloadPng(svg.current, `delvecat-${model.name.toLowerCase().replace(/\s+/g, "-")}-graph`).catch((e) => setNote(String(e))); }} aria-label="Download the graph as PNG">PNG</button>
        <span className="bloom-legend" role="group" aria-label="Show stages">
          {counts.map(([s, n, shown]) => (
            <label key={s} className="bloom-legend-item">
              <input type="checkbox" checked={!hidden.has(s)} onChange={(e) => setHidden((h) => { const x = new Set(h); if (e.target.checked) x.delete(s); else x.add(s); return x; })} />
              <svg width="16" height="16" viewBox="-9 -9 18 18" aria-hidden="true"><Shape def={stageDef(s)} r={7} /></svg>
              {stageDef(s)?.label} <span className="muted">{n === shown ? n.toLocaleString() : `${shown.toLocaleString()} of ${n.toLocaleString()}`}</span>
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
                {" "}{model.typeMarks && <span className="bloom-key-mark">{typeInitials(typeLabel(t as Entity["type"]))}</span>} {typeLabel(t as Entity["type"])} <span className="muted">{n.toLocaleString()}</span></label>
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
        {model.sameMachine && <label className="sort"><input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} /> Group machines</label>}
        <label className="sort"><input type="checkbox" checked={problems} onChange={(e) => setProblems(e.target.checked)} /> Only with health problems</label>
        <input type="search" className="bloom-mark" placeholder="Highlight…" value={mark} onChange={(e) => setMark(e.target.value)} aria-label="Highlight objects whose name contains" />
        <span className="muted small" role="status">
          {(list.length - context.size).toLocaleString()} of {all.length.toLocaleString()} shown
          {context.size > 0 && ` · ${context.size.toLocaleString()} greyed: hidden by a filter, kept to show how the rest connects`}
          {unreachable > 0 && ` · ${unreachable.toLocaleString()} left out: reached only through a hidden link type`}
        </span>
        {(filtersOn || mark) && <button type="button" className="link-btn small" onClick={clearFilters}>Clear filters</button>}
      </div>
      {note && <p className="notice small">{note}</p>}
      <div className="bloom-body">
        <div className="bloom-canvas">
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
              const same = e.kind === "same machine";
              const ref = (el: SVGLineElement | SVGPolylineElement | null) => { if (el) linkEls.current.set(e.key, { el, s, t, rt }); else linkEls.current.delete(e.key); };
              const onPath = !!path?.keys.has(e.key);
              const cls = `bloom-link${on || onPath ? " on" : ""}${onPath ? " path" : ""}${focus && !on && !onPath ? " dim" : ""}${same ? " same" : ""}`;
              // The relationship in its own direction, whichever way the arrow points.
              const title = <title>{`${(e.source as Node).label} ${e.kind} ${(e.target as Node).label}`}</title>;
              const x1 = s.x ?? 0, y1 = s.y ?? 0, x2 = (t.x ?? 0) - (dx / d) * rt, y2 = (t.y ?? 0) - (dy / d) * rt;
              // Many arrows into one object would pile up at its edge: theirs go mid-link.
              if (!same && (arrowsInto.get(t.id) ?? 0) > BUSY_ARROWS) {
                return <polyline key={e.key} ref={ref} points={`${x1},${y1} ${(x1 + x2) / 2},${(y1 + y2) / 2} ${x2},${y2}`} className={cls} fill="none" markerMid="url(#bloom-arrow)">{title}</polyline>;
              }
              return <line key={e.key} ref={ref} x1={x1} y1={y1} x2={x2} y2={y2} className={cls} markerEnd={same ? undefined : "url(#bloom-arrow)"}>{title}</line>;
            })}
            {/* The object in focus last: drawn over the others, its label too. */}
            {[...list.filter((n) => n.id !== selShown), ...list.filter((n) => n.id === selShown)].map((n) => {
              const r = radii.get(n.id)!;
              const dim = mark.trim() ? !marked(n) && n.id !== selShown : !!focus && !near.has(n.id) && !path?.ids.has(n.id);
              const first = prio.has(n.id);
              const group = membersOf.get(n.id);
              const name = n.bundle ? n.label : group ? `Machine ${n.label}: ${group.map((m) => typeName(m.entity!)).join(", ")}` : `${typeName(n.entity!)}: ${n.label}`;
              const badge = n.entity && model.badgeOf?.(n.entity);
              const ring = n.entity && ringOf.get(stackOfNode(n)?.key ?? "");
              return (
                <g key={n.id} ref={(el) => { if (el) nodeEls.current.set(n.id, el); else nodeEls.current.delete(n.id); }} transform={`translate(${n.x ?? 0},${n.y ?? 0})`} tabIndex={0} role="button"
                  aria-label={`${name}${n.bundle ? ". Press plus to open" : n.expanded ? ", expanded" : ". Press plus to expand"}`}
                  aria-pressed={n.id === selShown}
                  className={`bloom-node${context.has(n.id) ? " context" : ""}${n.id === selShown ? " selected" : ""}${path?.ids.has(n.id) ? " on-path" : ""}${dim ? " dim" : ""}${n.fx != null ? " pinned" : ""}`}
                  onPointerDown={(e) => onDown(e, n.id)} onDoubleClick={(e) => { e.stopPropagation(); expandShown(n.id); }}
                  onPointerEnter={() => setHover(n.id)} onPointerLeave={() => setHover(undefined)}
                  onFocus={() => setHover(n.id)} onBlur={() => setHover(undefined)} onKeyDown={(e) => onKey(e, n)}>
                  <title>{`${name}${n.entity && model.weightText(n.entity) ? ` · ${model.weightText(n.entity)}` : ""}${ring ? ` · ${stackOfNode(n)!.name}` : ""}${badge ? `. ${badge.title}` : ""}${context.has(n.id) ? ". Hidden by a filter: shown greyed to keep its links" : ""}`}</title>
                  {ring && <circle className="bloom-stack-ring" r={r + 8} strokeDasharray={ring} />}
                  {group && <circle className="bloom-machine-ring" r={r + 4.5} style={{ stroke: stageDef(n.stage)?.color }} />}
                  <Shape def={stageDef(n.stage)} r={r} bundle={!!n.bundle} />
                  {model.typeMarks && n.entity && <text className="bloom-type-mark" textAnchor="middle" dy="3.5">{group ? "M" : typeInitials(typeName(n.entity))}</text>}
                  {badge && <g className="bloom-badge" transform={`translate(${-r * 0.85},${-r * 0.85})`}><circle r={6} /><text textAnchor="middle" dy="3.5">{badge.text}</text></g>}
                  {n.bundle && <text className="bloom-bundle-count" textAnchor="middle" dy="4">{members(n) > 99 ? "99+" : members(n)}</text>}
                  {!n.bundle && !n.expanded && <circle className="bloom-more" cx={r * 0.8} cy={-r * 0.8} r={3} />}
                  <text ref={(el) => { if (el) labelEls.current.set(n.id, el); else labelEls.current.delete(n.id); }} className={`bloom-label${first ? "" : " bloom-label-off"}`} x={r + 4} y={4}>{labelOf(n)}</text>
                </g>
              );
            })}
          </g>
        </svg>
        <ul className="bloom-key small muted" aria-label="Key">
          <li><svg width="30" height="10" aria-hidden="true"><line x1="2" y1="5" x2="22" y2="5" className="bloom-link" markerEnd="url(#bloom-arrow)" /></svg> {model.arrowText ?? "a link (hover it for the relationship)"}</li>
          {(hasSame || grouped) && <li><svg width="30" height="10" aria-hidden="true"><line x1="2" y1="5" x2="28" y2="5" className="bloom-link same" /></svg> same machine: the names match (Splunk does not say so)</li>}
          {context.size > 0 && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={6} className="bloom-key-context" /></svg> greyed: hidden by a filter, kept to show the link</li>}
          {membersOf.size > 0 && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={7.5} className="bloom-machine-ring" /><circle r={4} className="bloom-key-dot" /></svg> M: a machine, its roles drawn as one</li>}
          {model.typeMarks && <li><span className="bloom-key-mark">DC</span> the type's initials (Types lists them)</li>}
          {badges > 0 && <li><svg width="14" height="14" viewBox="-7 -7 14 14" aria-hidden="true" className="bloom-badge"><circle r={6} /><text textAnchor="middle" dy="3.5">?</text></svg> a name several machines have: not linked</li>}
          {ringKeys.length > 0 && <li>No ring: built here</li>}
          {ringKeys.map(([k, name]) => <li key={k}><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={7.5} className="bloom-stack-ring" strokeDasharray={ringOf.get(k)} /></svg> imported from {name}</li>)}
        </ul>
        </div>
        <aside className="bloom-panel" aria-label="Selected object">
          {sel ? (
            <>
              <span className="type-badge">{sel.bundle ? "Bundle" : typeName(sel.entity!)}</span>
              <Heading className="bloom-title">{sel.bundle ? sel.label : sel.entity!.displayName ?? sel.entity!.name}</Heading>
              <p className="small muted">{stageDef(sel.stage)?.label}{sel.entity && model.weightText(sel.entity) ? ` · ${model.weightText(sel.entity)}` : ""}{sel.entity?.instance ? ` · ${instanceById.get(sel.entity.instance)?.name ?? sel.entity.instance}` : ""}</p>
              <div className="bloom-actions">
                <button type="button" className="btn btn-small btn-primary" onClick={() => expandShown(sel.id)} disabled={!sel.bundle && (membersOf.get(sel.id) ?? [sel]).every((m) => m.expanded)}>
                  {sel.bundle ? `Open ${Math.min(OPEN_AT_ONCE, sel.bundle.members.length)}` : sel.expanded ? "Expanded" : "Expand"}
                </button>
                {sel.expanded && <button type="button" className="btn btn-small" onClick={() => fold(sel.id)}>Fold</button>}
                <button type="button" className="btn btn-small" onClick={() => hide(sel.id)}>Hide</button>
                {sel.entity && <button type="button" className="btn btn-small" onClick={() => { setStart(sel.id); begin(sel.entity!); }}>Start here</button>}
              </div>
              {sel.entity && <p className="small"><Link to={model.pageOf?.(sel.entity) ?? entityPath(sel.entity.id)}>Open its page</Link></p>}
              {sel.entity && (
                <div className="bloom-path small">
                  <span className="bloom-find">
                    <input type="search" placeholder="How is it connected to…" value={pathQ} onChange={(e) => setPathQ(e.target.value)} aria-label={`Find a path from ${sel.entity.displayName ?? sel.entity.name} to`} />
                    {pathMatches.length > 0 && (
                      <ul className="bloom-matches" role="listbox" aria-label="Objects to find a path to">
                        {pathMatches.filter((m) => m.id !== sel.entity!.id).map((m) => (
                          <li key={m.id}><button type="button" role="option" aria-selected={false} onClick={() => findPath(sel.entity!, m)}>
                            {m.displayName ?? m.name} <span className="muted small">{typeName(m)}</span>
                          </button></li>
                        ))}
                      </ul>
                    )}
                  </span>
                  {pathNote && <p className="muted" role="status">{pathNote}</p>}
                  {path && (
                    <p role="status"><strong>Path</strong> ({(path.names.length - 1).toLocaleString()} link{path.names.length === 2 ? "" : "s"}): {path.names.join(" → ")}{" "}
                      <button type="button" className="link-btn" onClick={() => setPath(null)}>Clear</button></p>
                  )}
                </div>
              )}
              {membersOf.get(sel.id) && (
                <div className="small">
                  <strong>This machine's roles</strong> <span className="muted">(matched by name)</span>
                  <ul className="bloom-neighbours">
                    {membersOf.get(sel.id)!.map((m) => <li key={m.id}>{typeName(m.entity!)} <Link to={entityPath(m.id)}>{m.label}</Link>{m.entity!.instance !== sel.entity?.instance ? <span className="muted"> · {instanceById.get(m.entity!.instance)?.name ?? m.entity!.instance}</span> : null}</li>)}
                  </ul>
                </div>
              )}
              {sel.entity && model.noteOf?.(catalog, sel.entity) && <p className="small notice">{model.noteOf(catalog, sel.entity)}</p>}
              {sel.entity && <Neighbours model={model} catalog={catalog} id={sel.entity.id} />}
              {sel.entity && <NodeProperties key={sel.entity.id} catalog={catalog} entity={sel.entity} />}
              {sel.bundle && <p className="small muted">The largest first: {sel.bundle.members.slice(0, 5).map((m) => m.displayName ?? m.name).join(", ")}{sel.bundle.members.length > 5 ? "…" : ""}</p>}
            </>
          ) : <p className="muted small">Select an object in the graph.</p>}
          <p className="small muted bloom-help">Double-click or <kbd>+</kbd> to expand, <kbd>−</kbd> to fold, <kbd>Delete</kbd> to hide, arrow keys to move to the next object that way, <kbd>Enter</kbd> to select it. Drag a node to pin it, drag the background to pan, scroll to zoom. Arrows: {model.arrowText ?? "hover a link for the relationship"}.</p>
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
  // Matching machines by name: said in the panel's note.
  delete props.splunkServerOf;
  delete props.ambiguousMachineName;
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
