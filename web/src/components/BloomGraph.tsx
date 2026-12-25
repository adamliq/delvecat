/**
 * An interactive data flow graph that blooms out from one object: select a node to see
 * what it is, expand it (double-click, the Expand button or "+") to bring in its
 * neighbours, open a bundle ("+214 hosts") for its members, drag to arrange (and pin),
 * pan and zoom. Large fan-outs arrive as bundles so the graph stays readable.
 */
import { Fragment, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { byLabel } from "../lib/alpha";
import { Link } from "react-router-dom";
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type Simulation, type SimulationLinkDatum } from "d3-force";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { bloomWith, type GraphModel, type Neighbour } from "../lib/graphModel";
import { typeCode } from "../lib/typeCodes";
import { originOf } from "../lib/stacks";
import { shortestPaths, type Route } from "../lib/graphPath";
import { BUSY_LINKS } from "../lib/graphAnalysis";
import { downloadPng, downloadSvg } from "../lib/svgExport";
import { pluralTypeLabel, typeLabel } from "../lib/labels";
import { markStyle } from "../lib/marks";
import { entityPath } from "../lib/routes";
import { filterView } from "./bloom/filterView";
import { nearestInDirection } from "./bloom/geometry";
import { clusterOf, CLUSTER_ABOVE } from "./bloom/clusters";
import { jitter, Neighbours, NodeProperties, radius, Shape, type Node } from "./bloom/parts";
import { placeLabels as layoutLabels } from "./bloom/placeLabels";
import { clearOf, groupAt, groupRadius, linkLabelRule, MAX_DRAWN, roomLeft, shortLabel } from "./bloom/limits";
import { pathCleared, useGraphUrlState, type PathChoice, type Pins, type Step } from "./bloom/useGraphUrlState";
import { runLayout } from "./bloom/runLayout";
import { forceBand } from "./bloom/forces";
import { SearchBox } from "./bloom/FindBox";
import { StackTag } from "./StackTag";
import { reducedMotion } from "../lib/motion";
import { useNarrow } from "./NavParts";

/** A link between two objects: every kind of relationship it stands for (``kind`` first). */
interface Edge extends SimulationLinkDatum<Node> { key: string; kind: string; kinds: string[]; inferred?: boolean }

const OPEN_AT_ONCE = 25;
/** More arrows than this into one object go mid-link. */
const BUSY_ARROWS = 8;
const short = shortLabel;
/** A bundle: objects not in the graph yet ("+263 more sources"), unlike a group, which is. */
const moreLabel = (n: number, type: string) => `+${n.toLocaleString()} more ${(n === 1 ? typeLabel(type as Entity["type"]) : pluralTypeLabel(type as Entity["type"])).toLowerCase()}`;
/** Rings around objects imported from elsewhere (those built here have none), one style per source. */
const STACK_RINGS = ["5 3", "1.5 2.5", "8 3 2 3", "3 3"];
export function BloomGraph({ model, catalog, start, setStart, headingLevel = 3, seed }: {
  model: GraphModel; catalog: Catalog; start?: string; setStart: (id: string | undefined) => void;
  /** The selected object's heading, under the page's own. */ headingLevel?: 2 | 3;
  /** Objects to show instead of a starting object (a query's results), with the links between them. */
  seed?: { key: string; ids: string[] };
}) {
  // Two stacks can hold an object of one name: the node's name then says which.
  const multiStack = catalog.bundle.instances.length > 1;
  const Heading = headingLevel === 2 ? "h2" : "h3";
  const stageDef = (id: string) => model.stages.find((x) => x.id === id);
  const typeName = (e: Entity) => model.typeName?.(e) ?? typeLabel(e.type);
  const asked = useMemo(() => (start ? model.resolve?.(catalog, start) ?? catalog.byId.get(start) : undefined), [model, catalog, start]);
  const first = useMemo(() => asked ?? model.startObject(catalog), [asked, model, catalog]);
  /** A start named in the address that this catalog does not have (renamed, removed, another stack). */
  const [missingStart, setMissingStart] = useState<string | undefined>();
  useEffect(() => { setMissingStart(start && !asked ? start : undefined); }, [start, asked]);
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
  // The view's settings, kept in the page address (g…) so a link shares the same view.
  const {
    hidden, setHidden, hiddenTypes, setHiddenTypes, hiddenKinds, setHiddenKinds, stack, setStack, app, setApp,
    problems, setProblems, minDaily, setMinDaily, mark, setMark, grouped, setGrouped, filtersOn, clearFilters,
    layout, setLayout, arrows, setArrows, steps, setSteps, pins, setPins, sel: selParam, setSel,
  } = useGraphUrlState();
  // A stack in the address that this catalog does not have would hide everything: dropped.
  useEffect(() => { if (stack && !catalog.bundle.instances.some((i) => i.id === stack)) setStack(""); }, [catalog, stack, setStack]);
  // What was explored, for the address (a copied link reopens the same graph): the steps taken
  // since the start, replayed in order when the page opens with them.
  const trail = useRef<Step[]>(steps);
  const replaying = useRef(false);
  const pendingReplay = useRef(steps.length || Object.keys(pins).length || selParam ? { steps, pins, sel: selParam } : null);
  // How the selected object is connected to another: the path found, drawn and marked.
  const [path, setPath] = useState<{ ids: Set<string>; keys: Set<string>; names: string[] } | null>(null);
  const [pathNote, setPathNote] = useState<string | null>(null);
  // The other routes of the same length, and the busy objects not gone through.
  /** Said once, after the path is cleared. */
  const [justCleared, setJustCleared] = useState(false);
  const [routes, setRoutes] = useState<{ from: Entity; to: Entity; list: Route[]; at: number; more: boolean; busy: Entity[]; allowBusy: boolean } | null>(null);
  const [note, setNote] = useState<string | null>(null);
  // Arrows in the stored direction, as Cypher matches them; the way data flows on request
  // (a model without the choice always draws its own way).
  const flowArrows = arrows ? arrows === "flow" && !!model.flowToggle : !model.flowToggle;
  const setFlowArrows = (v: boolean) => setArrows(v === !model.flowToggle ? "" : v ? "flow" : "stored");
  const flips = (kind: string) => flowArrows && !!model.reversed?.(kind);
  // Areas (columns by area), Force (free) or Data flow (by hops along the data from the start).
  const layoutRef = useRef(layout);
  layoutRef.current = layout;
  const startRef = useRef<string | undefined>(undefined);
  const svg = useRef<SVGSVGElement>(null);
  // After a bloom, fit the view once the layout has settled (unless the person moved it).
  const fitWhenSettled = useRef(false);
  /** How many objects were drawn last time (groups and bundles count once): the cap is on these. */
  const drawnRef = useRef(0);
  // After a change is laid out and drawn: fit it into view.
  const fitAfterDraw = useRef(false);
  /** Until when a fit of its own may follow the labels as they are placed (a fit changes their
   * size on screen, so it can take a few); a fit then only when something is cut off. */
  const refitAfterPlace = useRef(0);
  // Stops the layout run under way (a newer change stops an older one).
  const cancelLayout = useRef<(() => void) | undefined>(undefined);
  const W = 1100, H = model.height ?? 640;
  /** Where an object's stage column is across the graph: the start object is pinned there,
   * and the layout holds every object near its own. */
  const stageX = (m: GraphModel, n: Node) => (((n.entity && m.xOf?.(n.entity)) ?? m.stages.find((x) => x.id === n.stage)?.x ?? 0.5) * 0.84 + 0.08) * W;
  // Clusters opened (bloom/clusters.ts), and the cluster objects drawn (kept between renders).
  const [openClusters, setOpenClusters] = useState<Set<string>>(new Set());
  const clusterNodes = useRef(new Map<string, Node>());
  // How much larger labels are drawn than usual (zoomed out they keep their size on screen).
  const labelScale = useRef(1);

  const redraw = useCallback(() => setFrame((f) => f + 1), []);
  // Each tick of the layout moves what is drawn directly (positions only); React draws again
  // only when what is shown changes.
  const nodeEls = useRef(new Map<string, SVGGElement>());
  const linkEls = useRef(new Map<string, { el: SVGPathElement; s: Node; t: Node; rt: number; curve: boolean; busy: boolean }>());
  const linkLabelEls = useRef(new Map<string, SVGTextElement>());
  const labelEls = useRef(new Map<string, SVGTextElement>());
  // What is drawn now, for placing labels once the layout settles.
  const drawn = useRef<{ list: Node[]; links: Edge[]; r: Map<string, number>; keep: Set<string>; prio: Set<string> }>({ list: [], links: [], r: new Map(), keep: new Set(), prio: new Set() });
  const widths = useRef(new Map<string, number>());
  const needPlace = useRef(true);
  /** Place every label (bloom/placeLabels.ts) and apply it to the drawing. */
  const placeLabels = useCallback(() => {
    const { list, links, r, keep, prio } = drawn.current;
    const items = list.map((n) => {
      const el = labelEls.current.get(n.id);
      let width = 0;
      if (el) {
        const text = el.textContent ?? "";
        // Widths are kept as drawn at the usual size.
        width = widths.current.get(text) ?? ((el.getComputedTextLength() || text.length * 6.2 * labelScale.current) / labelScale.current);
        widths.current.set(text, width);
      }
      return { id: n.id, x: n.x ?? 0, y: n.y ?? 0, r: r.get(n.id) ?? 9, width, weight: n.weight, keep: keep.has(n.id), prio: prio.has(n.id), labelled: !!el };
    });
    const segs = links.map((e) => { const a = e.source as Node, b = e.target as Node; return [a.x ?? 0, a.y ?? 0, b.x ?? 0, b.y ?? 0] as [number, number, number, number]; });
    for (const [id, p] of layoutLabels(items, segs, labelScale.current)) {
      const el = labelEls.current.get(id);
      if (!el) continue;
      el.setAttribute("x", String(p.x)); el.setAttribute("y", String(p.y)); el.setAttribute("text-anchor", p.anchor);
      el.classList.toggle("bloom-label-off", p.off);
    }
    // Link labels give way: to object names, then to each other (the selected object's
    // links first). A link's type is still in its tooltip.
    const taken: DOMRect[] = [];
    for (const el of labelEls.current.values()) if (!el.classList.contains("bloom-label-off")) taken.push(el.getBoundingClientRect());
    // ...and to the objects themselves: a link's type half under a mark reads as nonsense.
    for (const el of nodeEls.current.values()) { const m = el.querySelector(".bloom-shape"); if (m) taken.push(m.getBoundingClientRect()); }
    const hits = (a: DOMRect, b: DOMRect) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > 2 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 2;
    const linkLabels = [...linkLabelEls.current.values()].sort((x, y) => Number(y.classList.contains("on")) - Number(x.classList.contains("on")));
    for (const el of linkLabels) {
      el.classList.remove("bloom-label-off");
      const box = el.getBoundingClientRect();
      const off = box.width > 0 && taken.some((t) => hits(box, t));
      el.classList.toggle("bloom-label-off", off);
      if (!off) taken.push(box);
    }
    // The view fitted on its own before the labels were placed: fitted again to them, once,
    // so a name put on the far side of an object is not cut off at the edge.
    if (Date.now() < refitAfterPlace.current && !userView.current && overflowsRef.current()) fitRef.current();
  }, []);
  const paint = useCallback(() => {
    // A cluster sits at the centre of its members (which the layout keeps moving).
    for (const c of clusterNodes.current.values()) {
      const ms = c.cluster!.members;
      c.x = ms.reduce((t, m) => t + (m.x ?? 0), 0) / ms.length;
      c.y = ms.reduce((t, m) => t + (m.y ?? 0), 0) / ms.length;
    }
    for (const [id, el] of nodeEls.current) {
      const n = nodes.current.get(id) ?? clusterNodes.current.get(id);
      if (n) el.setAttribute("transform", `translate(${n.x ?? 0},${n.y ?? 0})`);
    }
    for (const [key, { el, s, t, rt, curve, busy }] of linkEls.current) {
      el.setAttribute("d", linkPath(s, t, rt, curve, busy));
      linkLabelEls.current.get(key)?.setAttribute("transform", linkLabelAt(s, t, curve));
    }
  }, []);

  // The layout's forces read the model through this, so a new model (another scope) is used
  // at once rather than the one the simulation was made with.
  const modelRef = useRef(model);
  modelRef.current = model;
  const restart = useCallback(() => {
    const model = modelRef.current;
    const list = [...nodes.current.values()];
    const links = [...edges.current.values()];
    if (!sim.current) {
      sim.current = forceSimulation<Node, Edge>()
        .force("charge", forceManyBody<Node>().strength(-260).distanceMax(420))
        .force("y", forceY<Node>(H / 2).strength(0.05))
        .on("tick", () => {
          const alpha = sim.current?.alpha() ?? 1;
          paint();
          if (needPlace.current && alpha < 0.05) { needPlace.current = false; placeLabels(); }
          if (fitWhenSettled.current && alpha < 0.05) { fitWhenSettled.current = false; refitAfterPlace.current = Date.now() + 1500; fitRef.current(); }
        });
    }
    sim.current.nodes(list);
    // Stages left to right, as the data goes: collected, routed, stored, used. Held firmly, so
    // the columns stay columns at a few hundred objects.
    const lay = layoutRef.current;
    let band: ReturnType<typeof forceBand<Node>> | null = null;
    if (lay === "force") sim.current.force("x", forceX<Node>(W / 2).strength(0.04));
    else if (lay === "flow") {
      const depth = flowDepth(list, links, startRef.current, model);
      const col = (n: Node) => W / 2 + (depth.get(n.id) ?? 0) * 170;
      sim.current.force("x", forceX<Node>(col).strength(0.9));
      band = forceBand<Node>(col, (n) => 70 - radius(n, model.sizedStage, model.sizeRef));
    } else {
      sim.current.force("x", forceX<Node>((n) => stageX(model, n)).strength(0.9));
      // Inside the column drawn behind them (0.12 of the width): a hub's members stack in it.
      band = forceBand<Node>((n) => stageX(model, n), (n) => 0.06 * W - radius(n, model.sizedStage, model.sizeRef));
    }
    sim.current.force("link", forceLink<Node, Edge>(links).id((n) => n.id).distance((l) => ((l.source as Node).bundle || (l.target as Node).bundle ? 60 : 85)).strength(0.6));
    // Two passes keep objects apart when few are laid out; with many, most are inside groups.
    sim.current.force("collide", forceCollide<Node>((n) => radius(n, model.sizedStage, model.sizeRef) + 8).iterations(list.length > 400 ? 1 : 2));
    // After the collisions (forces run in the order first set): it bounds where they push.
    sim.current.force("band", null).force("band", band);
    // A fixed number of steps (about 130: cooling faster than d3's default), a few a frame
    // (bloom/runLayout.ts, shared with the schema network); a newer change stops an older run.
    const sm = sim.current;
    sm.stop();
    sm.alpha(0.8).alphaDecay(0.05);
    const still = reducedMotion();
    cancelLayout.current?.();
    cancelLayout.current = runLayout(sm, {
      perFrame: 25, max: 160,
      onFrame: still ? undefined : paint, // reduced motion: no drawing on the way, only where it settles
      onDone: () => {
        sm.alphaDecay(0.0228);
        fitAfterDraw.current = true;
        needPlace.current = true;
        redraw();
      },
    });
    // What is shown changed: draw it, then let it settle.
    redraw();
  // eslint-disable-next-line react-hooks/exhaustive-deps -- stageX reads only constants and its arguments
  }, [redraw, paint, placeLabels]);

  useEffect(() => () => { cancelLayout.current?.(); sim.current?.stop(); }, []);

  const node = (e: Entity, near?: Node, by?: string): Node => {
    let n = nodes.current.get(e.id);
    if (!n) {
      n = { id: e.id, entity: e, stage: model.stageOf(e) ?? model.stages[0].id, label: e.displayName ?? e.name, weight: model.weightOf(e), by,
        x: (near?.x ?? W / 2) + jitter(e.id, 0) * 60, y: (near?.y ?? H / 2) + jitter(e.id, 1) * 60 };
      nodes.current.set(e.id, n);
    }
    return n;
  };
  const link = (source: string, target: string, kind: string, inferred?: boolean, kinds?: string[]) => {
    const key = `${source}>${target}`;
    const all = kinds?.length ? kinds : [kind];
    const had = edges.current.get(key);
    // Another kind of relationship between the same two objects: one link with both.
    if (had) { for (const k of all) if (!had.kinds.includes(k)) had.kinds.push(k); return; }
    if (nodes.current.has(source) && nodes.current.has(target)) edges.current.set(key, { key, source, target, kind: all[0], kinds: [...all], inferred });
  };

  /** Note a step for the address (not while replaying one, nor for a query's results: those
   * are not in the address). */
  const record = (step: Step) => {
    if (replaying.current || seededRef.current) return;
    trail.current = [...trail.current, step];
    setSteps(trail.current);
  };
  /** Unmark the path: its objects stay, and a copied link no longer marks it either. */
  const clearPath = () => {
    setJustCleared(true);
    setPath(null);
    setRoutes(null);
    let i = trail.current.length - 1;
    while (i >= 0 && !(trail.current[i][0] === "t" && !pathCleared(trail.current[i]))) i--;
    if (i < 0 || replaying.current || seededRef.current) return;
    const t = trail.current[i] as ["t", string, string, PathChoice?];
    // Cleared, with the route chosen kept: replayed, the same objects stay.
    trail.current = trail.current.map((s, j) => (j === i ? ["t", t[1], t[2], { ...(t[3] || {}), cleared: true }] : s));
    setSteps(trail.current);
  };
  const seededRef = useRef<string | undefined>(undefined);

  const startId = first?.id;
  startRef.current = startId;
  // The selected object, in the address (not the start: that one is selected anyway).
  useEffect(() => {
    if (!seededRef.current && !pendingReplay.current) setSel(selected && selected !== startId ? selected : "");
  }, [selected, startId, setSel]);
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

  const expand = useCallback((id: string, pick?: (n: Neighbour) => boolean) => {
    const n = nodes.current.get(id);
    if (!n) return;
    const cap = roomLeft(nodes.current.size, drawnRef.current);
    if (!cap.room) { setNote(cap.why!); return; }
    setNote(null);
    if (n.bundle) {
      // Open a bundle: its first members join, the rest stay bundled.
      // Members that pass the filters first.
      n.bundle.members = [...n.bundle.members.filter((m) => passesEntity(m)), ...n.bundle.members.filter((m) => !passesEntity(m))];
      // Never past the cap: at most the room left.
      const take = n.bundle.members.slice(0, Math.min(OPEN_AT_ONCE, cap.room));
      for (const m of take) node(m, n, n.bundle.anchor);
      for (const l of n.bundle.links) if (take.some((m) => m.id === l.source || m.id === l.target)) link(l.source, l.target, l.kind, l.inferred, l.kinds);
      n.bundle.members = n.bundle.members.slice(take.length);
      n.bundle.links = n.bundle.links.filter((l) => !take.some((m) => m.id === l.source || m.id === l.target));
      if (!n.bundle.members.length) {
        nodes.current.delete(id);
        for (const [k, e] of edges.current) {
          const a = (e.source as Node).id ?? (e.source as string), b = (e.target as Node).id ?? (e.target as string);
          if (a === id || b === id) edges.current.delete(k);
        }
      } else n.label = moreLabel(n.bundle.members.length, n.bundle.type);
      restart();
      return;
    }
    if (!n.entity) return;
    const { single: all, bundles } = bloomWith(model, catalog, id, 12, pick);
    // Never past the cap: what does not fit joins its type's bundle (opened later).
    const room = cap.room;
    const fresh = all.filter((x) => !nodes.current.has(x.entity.id));
    // When they do not fit, room is kept for a bundle of every type left over (one may be new).
    const bundleSlots = new Set([...bundles.map((b) => b.type), ...fresh.map((x) => x.entity.type)]).size;
    if (fresh.length + bundles.length > room && bundleSlots > room) { setNote(`The graph is full: no room for what ${n.label} connects to. Hide or fold some first.`); return; }
    const single = fresh.length + bundles.length <= room ? all : [...all.filter((x) => nodes.current.has(x.entity.id)), ...fresh.slice(0, Math.max(0, room - bundleSlots))];
    const over = fresh.filter((x) => !single.includes(x));
    if (over.length) {
      setNote(`The graph is full: ${over.length.toLocaleString()} more are in bundles to open when there is room.`);
      for (const x of over) {
        const b = bundles.find((y) => y.type === x.entity.type);
        if (b) b.items.push(x); else bundles.push({ type: x.entity.type, items: [x] });
      }
    }
    for (const s of single) { node(s.entity, n, id); link(s.link.source, s.link.target, s.link.kind, s.link.inferred, s.link.kinds); }
    for (const b of bundles) {
      const shown = b.items.filter((i) => nodes.current.has(i.entity.id));
      const rest = b.items.filter((i) => !nodes.current.has(i.entity.id));
      for (const s of shown) link(s.link.source, s.link.target, s.link.kind, s.link.inferred, s.link.kinds);
      if (!rest.length) continue;
      const bid = `bundle:${id}:${b.type}`;
      const sample = rest[0].entity;
      nodes.current.set(bid, {
        id: bid, stage: model.stageOf(sample) ?? model.stages[0].id, weight: 0, by: id,
        label: moreLabel(rest.length, b.type),
        bundle: { type: b.type, members: rest.map((r) => r.entity), links: rest.map((r) => r.link), anchor: id },
        x: (n.x ?? W / 2) + jitter(bid, 0) * 60, y: (n.y ?? H / 2) + jitter(bid, 1) * 60,
      });
      // The bundle sits on the side its members are: upstream or downstream of the object.
      if (rest[0].link.target === id) link(bid, id, rest[0].link.kind); else link(id, bid, rest[0].link.kind);
    }
    if (!pick) n.expanded = true; // only some relationships: still more to expand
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
    setPath(null); setPathNote(null); setRoutes(null);
    nodes.current.clear();
    edges.current.clear();
    const n = node(e);
    // Pinned where its stage is (a server on the left, an index in the middle).
    n.fx = layoutRef.current === "areas" ? stageX(model, n) : W / 2; n.fy = H / 2;
    setOpenClusters(new Set());
    setSelected(e.id);
    setView({ x: 0, y: 0, k: 1 });
    trail.current = [];
    setSteps([]); setPins({});
    expandRef.current(e.id);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  // Only a new starting object starts again: changing a filter keeps what was explored.
  const expandRef = useRef(expand);
  expandRef.current = expand;
  // A query's results: those objects, the links between them, nothing expanded yet.
  const seeded = seededRef;
  const begun = useRef<Entity | undefined>(undefined);
  useEffect(() => {
    if (seed) {
      if (seeded.current === seed.key) return;
      seeded.current = seed.key;
      nodes.current.clear();
      edges.current.clear();
      const ids = seed.ids.slice(0, MAX_DRAWN);
      const want = new Set(ids);
      for (const id of ids) { const e = model.resolve?.(catalog, id) ?? catalog.byId.get(id); if (e) node(e); }
      for (const id of ids) for (const nb of model.neighbours(catalog, id)) if (want.has(nb.entity.id)) link(nb.link.source, nb.link.target, nb.link.kind, nb.link.inferred, nb.link.kinds);
      roots.current = new Set(ids);
      setSelected(ids[0]);
      setView({ x: 0, y: 0, k: 1 });
      restart();
      return;
    }
    if (seeded.current) begun.current = undefined;
    seeded.current = undefined;
    // Started once per starting object: an effect run again for the same one (React does so
    // in development) must not wipe out the steps a copied link just replayed.
    if (first && begun.current !== first) {
      begun.current = first;
      const r = pendingReplay.current;
      pendingReplay.current = null;
      begin(first);
      if (r) replay(r);
    } else if (first) restart(); // the same start: keep what is drawn, set it moving again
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
  // Two fingers on the graph zoom it about the point between them (a phone has no zoom buttons,
  // and the page's own pinch is off over the graph so a drag pans it).
  const touches = useRef(new Map<number, { sx: number; sy: number }>());
  const pinch = useRef<{ d: number; mx: number; my: number; v: { x: number; y: number; k: number } } | null>(null);
  const pinchState = () => {
    const [a, b] = [...touches.current.values()];
    return { d: Math.hypot(a.sx - b.sx, a.sy - b.sy) || 1, mx: (a.sx + b.sx) / 2, my: (a.sy + b.sy) / 2 };
  };
  const onDown = (e: React.PointerEvent, id?: string) => {
    e.stopPropagation();
    (e.currentTarget as Element).setPointerCapture?.(e.pointerId);
    const p = toGraph(e.clientX, e.clientY);
    if (e.pointerType === "touch") {
      touches.current.set(e.pointerId, { sx: p.sx, sy: p.sy });
      if (touches.current.size === 2) {
        // A drag of an object started by the first finger ends where it is.
        const d0 = drag.current;
        if (d0?.id) { const n = nodes.current.get(d0.id); if (n && !d0.moved) { n.fx = undefined; n.fy = undefined; } }
        drag.current = null;
        pinch.current = { ...pinchState(), v: viewRef.current };
        fitWhenSettled.current = false; userView.current = true;
        return;
      }
      if (touches.current.size > 2) return;
    }
    drag.current = { id: id && !(e.target as Element).closest?.(".bloom-label") ? nearestTo(id, p.x, p.y) : id, x: p.sx, y: p.sy, vx: viewRef.current.x, vy: viewRef.current.y, moved: false };
  };
  // The tap targets of close objects overlap (on a phone they are wider than the marks, and
  // small marks may overlap too): a press, unless on an object's name, goes to the object whose
  // mark it is deepest inside, or nearest to, not the one drawn on top.
  const nearestTo = (id: string, x: number, y: number) => {
    const { list: shown, r } = drawn.current;
    let best = id, bd = Infinity;
    for (const n of shown) {
      const d = Math.hypot((n.x ?? 0) - x, (n.y ?? 0) - y) - (r.get(n.id) ?? 0);
      if (d < bd || (d === bd && n.id === id)) { best = n.id; bd = d; }
    }
    return best;
  };
  const onMove = (e: React.PointerEvent) => {
    if (e.pointerType === "touch" && touches.current.has(e.pointerId)) {
      const t = toGraph(e.clientX, e.clientY);
      touches.current.set(e.pointerId, { sx: t.sx, sy: t.sy });
      const pc = pinch.current;
      if (pc && touches.current.size >= 2) {
        const now = pinchState();
        const k = Math.min(3, Math.max(0.25, pc.v.k * (now.d / pc.d)));
        // The graph point under the fingers' middle stays under it.
        const gx = (pc.mx - pc.v.x) / pc.v.k, gy = (pc.my - pc.v.y) / pc.v.k;
        applyView({ k, x: now.mx - gx * k, y: now.my - gy * k });
        return;
      }
    }
    const d = drag.current;
    if (!d) return;
    const p = toGraph(e.clientX, e.clientY);
    if (Math.abs(p.sx - d.x) + Math.abs(p.sy - d.y) > 3) d.moved = true;
    if (d.id) {
      const n = nodes.current.get(d.id);
      if (n) { n.fx = p.x; n.fy = p.y; sim.current?.alphaTarget(0.2).restart(); }
    } else { fitWhenSettled.current = false; userView.current = true; applyView({ ...viewRef.current, x: d.vx + (p.sx - d.x), y: d.vy + (p.sy - d.y) }); }
  };
  const onUp = (e?: React.PointerEvent) => {
    if (e?.pointerType === "touch") {
      touches.current.delete(e.pointerId);
      if (pinch.current) {
        // Fingers lifted: the zoom is kept; a finger left down does not start a drag.
        if (touches.current.size < 2) { pinch.current = null; setViewState(viewRef.current); }
        drag.current = null;
        return;
      }
    }
    const d = drag.current;
    drag.current = null;
    sim.current?.alphaTarget(0);
    if (d?.id && d.moved) needPlace.current = true;
    if (d && !d.id && d.moved) setViewState(viewRef.current);
    // A node dragged is pinned where it was left: draw it so, and keep it in the address.
    if (d?.id && d.moved) {
      const n = nodes.current.get(d.id);
      if (n && n.fx != null && n.fy != null && !seededRef.current) { const id = d.id; setPins((p) => ({ ...p, [id]: [Math.round(n.fx!), Math.round(n.fy!)] })); }
      redraw();
    }
    if (d?.id && !d.moved) setSelected(d.id);
  };
  const onWheel = (e: React.WheelEvent) => {
    e.preventDefault();
    fitWhenSettled.current = false;
    userView.current = true;
    const p = toGraph(e.clientX, e.clientY);
    const v = viewRef.current;
    const k = Math.min(3, Math.max(0.25, v.k * (e.deltaY < 0 ? 1.15 : 1 / 1.15)));
    applyView({ k, x: p.sx - p.x * k, y: p.sy - p.y * k });
    settleView();
  };
  /** The person zoomed or panned: a resize keeps their view rather than fitting again. */
  const userView = useRef(false);
  const zoom = (f: number) => { userView.current = true; zoomBy(f); };
  const zoomBy = (f: number) => setView((v) => {
    const k = Math.min(3, Math.max(0.25, v.k * f));
    return { k, x: W / 2 - ((W / 2 - v.x) / v.k) * k, y: H / 2 - ((H / 2 - v.y) / v.k) * k };
  });
  const fitRef = useRef<() => void>(() => undefined);
  /** Where everything drawn is, the labels shown beside the objects too (graph units, padded). */
  const graphBox = (): [number, number, number, number] | null => {
    const { list, r } = drawn.current;
    if (!list.length) return null;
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
    return [x0 - 24, y0 - 24, x1 + 24, y1 + 24];
  };
  const fit = () => {
    userView.current = false;
    const b = graphBox();
    if (!b) return;
    const [x0, y0, x1, y1] = b;
    // Up to 1.7: a small graph fills the space, still at a size that reads as a graph.
    // Below the toolbar where it floats over the drawing, so nothing is fitted under it.
    const bar = canvasRef.current?.querySelector(".bloom-float-bar")?.getBoundingClientRect();
    const frame = svg.current?.getBoundingClientRect();
    const top = bar && frame?.height ? Math.min(H * 0.4, Math.max(0, ((bar.bottom - frame.top) * H) / frame.height)) : 0;
    const k = Math.min(1.7, Math.max(0.25, Math.min(W / (x1 - x0), (H - top) / (y1 - y0))));
    setView({ k, x: W / 2 - ((x0 + x1) / 2) * k, y: top + (H - top) / 2 - ((y0 + y1) / 2) * k });
  };
  fitRef.current = fit;
  /** Whether anything drawn (labels too) is outside the view now. */
  const overflowsRef = useRef<() => boolean>(() => false);
  overflowsRef.current = () => {
    const b = graphBox();
    if (!b) return false;
    const v = viewRef.current, pad = 20; // graphBox pads by 24: within that is fine
    return (b[0] + pad) * v.k + v.x < 0 || (b[2] - pad) * v.k + v.x > W || (b[1] + pad) * v.k + v.y < 0 || (b[3] - pad) * v.k + v.y > H;
  };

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
    const view = filterView({
      links: links.map((e) => ({ a: (e.source as Node).id, b: (e.target as Node).id, kinds: e.kinds })),
      roots: roots.current, ids: new Set(all.map((n) => n.id)), passing: new Set(all.filter(passes).map((n) => n.id)), hiddenKinds,
    });
    for (const id of view.context) context.add(id);
    unreachable = view.unreachable;
    list = all.filter((n) => view.keep.has(n.id) || view.context.has(n.id));
    const drawnIds = new Set(list.map((n) => n.id));
    links = links.filter((e) => !e.kinds.every((k) => hiddenKinds.has(k)) && drawnIds.has((e.source as Node).id) && drawnIds.has((e.target as Node).id));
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
        merged.push(s === a && t === b ? e : { key: `${s}>${t}`, kind: e.kind, kinds: e.kinds, source: nodes.current.get(s)!, target: nodes.current.get(t)! });
      }
      links = merged;
    }
  }
  // Above CLUSTER_ABOVE objects, objects of one type in one area are drawn as one cluster
  // (bloom/clusters.ts), never the start, the selected one, one expanded, highlighted, on a
  // path or greyed. A cluster opens on request.
  const clusterIdOf = new Map<string, string>();
  {
    const keep = (n: Node) => n.id === startId || n.id === selected || !!n.expanded || !!path?.ids.has(n.id) || context.has(n.id)
      || (!!mark.trim() && n.label.toLowerCase().includes(mark.trim().toLowerCase())) || membersOf.has(n.id);
    const cl = clusterOf(list.filter((n) => !n.bundle).map((n) => ({ id: n.id, stage: n.stage, type: n.entity?.type ?? "", keep: keep(n) })), openClusters);
    const shownClusters = new Set<string>();
    if (cl.size) {
      const groups = new Map<string, Node[]>();
      for (const n of list) { const k = cl.get(n.id); if (k) { const g = groups.get(k); if (g) g.push(n); else groups.set(k, [n]); } }
      for (const [k, ms] of groups) {
        const cid = `cluster:${k}`;
        let c = clusterNodes.current.get(cid);
        if (!c) { c = { id: cid, stage: ms[0].stage, label: "", weight: 0 }; clusterNodes.current.set(cid, c); }
        const type = ms[0].entity?.type ?? "";
        c.cluster = { key: k, type, members: ms };
        c.label = `${ms.length.toLocaleString()} ${pluralTypeLabel(type as Entity["type"]).toLowerCase()}`;
        // At a member, not the members' middle (which around a hub is the hub itself).
        // Clear of the objects drawn on their own (a hub above all), so it and its label show.
        // Bundles and the groups placed before it count too.
        const others = [...list.filter((x) => !cl.has(x.id)), ...[...shownClusters].map((id) => clusterNodes.current.get(id)!)];
        const at = clearOf(groupAt(ms), groupRadius(ms.length, "group"), others.map((x) => ({ x: x.x, y: x.y, r: radius(x, model.sizedStage, model.sizeRef) })));
        c.x = at.x; c.y = at.y;
        for (const m of ms) clusterIdOf.set(m.id, cid);
        shownClusters.add(cid);
      }
      list = [...list.filter((n) => !cl.has(n.id)), ...[...shownClusters].map((id) => clusterNodes.current.get(id)!)];
      const seen = new Set<string>();
      const merged: Edge[] = [];
      for (const e of links) {
        const a = (e.source as Node).id, b = (e.target as Node).id;
        const s = clusterIdOf.get(a) ?? a, t = clusterIdOf.get(b) ?? b;
        if (s === t) continue;
        const key = `${s}>${t}`;
        const had = merged.find((x) => x.key === key);
        if (had) { for (const k of e.kinds) if (!had.kinds.includes(k)) had.kinds.push(k); continue; }
        if (seen.has(key)) continue;
        seen.add(key);
        merged.push(s === a && t === b ? e : { key, kind: e.kind, kinds: [...e.kinds], source: nodes.current.get(s) ?? clusterNodes.current.get(s)!, target: nodes.current.get(t) ?? clusterNodes.current.get(t)! });
      }
      links = merged;
    }
    for (const id of [...clusterNodes.current.keys()]) if (!shownClusters.has(id)) clusterNodes.current.delete(id);
  }
  const clustered = clusterIdOf.size;
  drawnRef.current = list.length;
  const shownId = (id: string | undefined) => (id ? repOf.get(id) ?? clusterIdOf.get(id) ?? id : undefined);
  const kindCounts = [...[...edges.current.values()].reduce((m, e) => { for (const k of e.kinds) m.set(k, (m.get(k) ?? 0) + 1); return m; }, new Map<string, number>())].sort((a, b) => a[0].localeCompare(b[0]));
  const maxW = Math.max(1, ...list.map((n) => n.weight));
  // A bundle opened (or a node hidden) while hovered or focused is gone: not the focus.
  const hovered = shownId(hover && (nodes.current.has(hover) || clusterNodes.current.has(hover)) ? hover : undefined);
  const focus = hovered ?? shownId(selected);
  const selShown = shownId(selected);
  // The selected object's links are marked; only hovering dims the rest (the start object
  // no longer greys out the whole graph).
  const near = new Set<string>(focus ? [focus] : []);
  if (focus) for (const e of links) { const s = (e.source as Node).id, t = (e.target as Node).id; if (s === focus) near.add(t); if (t === focus) near.add(s); }
  const sel = selected ? nodes.current.get(selected) ?? clusterNodes.current.get(selected) : undefined;
  // One Tab stop in the graph (the selected object, else the first): arrow keys move within
  // it, so Tab goes on to the panel rather than through every object drawn.
  const tabStop = selShown && list.some((n) => n.id === selShown) ? selShown : list[0]?.id;
  const findStart = useCallback((text: string) => model.startable(catalog, text), [model, catalog]);
  const selEntityId = sel?.entity?.id;
  const findTarget = useCallback((text: string) => model.startable(catalog, text).filter((m) => m.id !== selEntityId), [model, catalog, selEntityId]);
  /** Draw the shortest path from the selected object to another, and mark it. */
  /** Add the shortest path between two objects to the graph and mark it; a note when not found. */
  const placePath = (from: Entity, to: Entity, opts: { allowBusy?: boolean; at?: number; fallback?: boolean } = {}): string | null => {
    const allowBusy = !!opts.allowBusy;
    let found = shortestPaths(model, catalog, from.id, to.id, { maxDegree: allowBusy ? Infinity : BUSY_LINKS });
    // An address replayed: the path it drew may have gone through busy objects.
    let throughBusy = allowBusy;
    if (!found.found && opts.fallback && found.busy.length) { found = shortestPaths(model, catalog, from.id, to.id); throughBusy = true; }
    const busy = found.busy;
    if (!found.found) {
      setRoutes(busy.length && !allowBusy ? { from, to, list: [], at: 0, more: false, busy, allowBusy } : null);
      return found.reason === "limit"
        ? `Stopped: the search looked at too many objects before the two met. Try objects that are fewer links apart.`
        : `${to.displayName ?? to.name} is not connected to ${from.displayName ?? from.name} within ${found.maxLinks} links${busy.length && !allowBusy ? ", leaving out busy objects" : ""}.`;
    }
    const at = Math.max(0, Math.min(Math.floor(Number(opts.at) || 0), found.routes.length - 1));
    const r = found.routes[at];
    const missing = r.objects.filter((o) => !nodes.current.has(o.id)).length;
    const pathCap = roomLeft(nodes.current.size, drawnRef.current);
    // No room: the route drawn (and marked in the list) stays the one it was.
    if (missing > pathCap.room) return pathCap.why ?? `No room for ${missing.toLocaleString()} more objects: hide or fold some first.`;
    setRoutes({ from, to, list: found.routes, at, more: found.more, busy, allowBusy: throughBusy });
    let prev = nodes.current.get(from.id);
    for (const o of r.objects) prev = node(o, prev, from.id);
    for (const l of r.links) link(l.source, l.target, l.kind, l.inferred, l.kinds);
    setPath({ ids: new Set(r.objects.map((o) => o.id)), keys: new Set(r.links.map((l) => `${l.source}>${l.target}`)), names: r.objects.map((o) => o.displayName ?? o.name) });
    return null;
  };
  const findPath = (from: Entity, to: Entity, opts: { allowBusy?: boolean; at?: number } = {}) => {
    // Another route of the same pair: the list stays (and the focus on it) while it is drawn.
    setPathNote("Looking for a path…"); setJustCleared(false);
    if (opts.at === undefined) setPath(null);
    setTimeout(() => {
      const note = placePath(from, to, opts);
      setPathNote(note);
      if (!note) {
        const choice = opts.at || opts.allowBusy ? { ...(opts.at ? { at: opts.at } : {}), ...(opts.allowBusy ? { busy: true } : {}) } : undefined;
        const step: Step = choice ? ["t", from.id, to.id, choice] : ["t", from.id, to.id];
        // Another route between the same two replaces the last one rather than adding a step.
        const last = trail.current[trail.current.length - 1];
        if (last && last[0] === "t" && last[1] === from.id && last[2] === to.id && !pathCleared(last) && !replaying.current && !seededRef.current) {
          trail.current = [...trail.current.slice(0, -1), step];
          setSteps(trail.current);
        } else record(step);
        restart();
      }
    }, 10);
  };
  /** Take the steps of an address again: the same objects expanded, groups opened, paths drawn,
   * then the pins and the selected object. Steps that no longer apply are skipped. */
  function replay(r: { steps: Step[]; pins: Pins; sel: string }) {
    replaying.current = true;
    const ent = (id: string) => model.resolve?.(catalog, id) ?? catalog.byId.get(id);
    const opened = new Set<string>();
    try {
      for (const st of r.steps) {
        if (st[0] === "e") expand(st[1]);
        else if (st[0] === "k") { const [, id, kind, out] = st; expand(id, (nb) => nb.link.kind === kind && (nb.link.source === id) === out); }
        else if (st[0] === "c") opened.add(st[1]);
        else if (st[0] === "f") fold(st[1]);
        else if (st[0] === "h") hide(st[1]);
        else if (st[0] === "t") {
          const a = ent(st[1]), b = ent(st[2]);
          const choice = typeof st[3] === "object" ? st[3] : undefined;
          if (a && b && nodes.current.has(a.id) && !placePath(a, b, { fallback: true, at: choice?.at, allowBusy: choice?.busy }) && pathCleared(st)) { setPath(null); setRoutes(null); }
        }
      }
    } finally { replaying.current = false; }
    trail.current = r.steps;
    setSteps(r.steps);
    if (opened.size) setOpenClusters(opened);
    // A pin from the address is kept where the view can reach it (a hand-edited link may say anything).
    const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));
    for (const [id, [x, y]] of Object.entries(r.pins)) { const n = nodes.current.get(id); if (n) { n.x = n.fx = clamp(x, -W / 2, W * 1.5); n.y = n.fy = clamp(y, -H, H * 2); } }
    setPins(r.pins);
    if (r.sel && (nodes.current.has(r.sel) || r.sel.startsWith("cluster:"))) setSelected(r.sel);
    restart();
  }
  const typeCounts = [...all.reduce((m, n) => {
    const t = n.bundle ? n.bundle.type : n.entity!.type;
    return m.set(t, (m.get(t) ?? 0) + (n.bundle ? n.bundle.members.length : 1));
  }, new Map<string, number>())].sort((a, b) => typeLabel(a[0] as Entity["type"]).localeCompare(typeLabel(b[0] as Entity["type"])));
  const ents = all.flatMap((n) => (n.entity ? [n.entity] : n.bundle?.members ?? []));
  // The value chosen stays an option (and the control shown) though nothing drawn has it now.
  const stacks = [...new Set([...ents.map((e) => e.instance), ...(stack ? [stack] : [])])].sort();
  const apps = [...new Set([...ents.map((e) => e.app ?? "").filter(Boolean), ...(app ? [app] : [])])].sort();
  const marked = (n: Node) => !!mark.trim() && n.label.toLowerCase().includes(mark.trim().toLowerCase());
  const markedCount = mark.trim() ? list.filter((n) => !context.has(n.id) && marked(n)).length : 0;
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
  const caption = (n: Node) => (n.entity && model.captionOf?.(n.entity)) || n.label;
  const labelOf = (n: Node) => {
    if (n.cluster) return n.label;
    // Hovered: the whole name, however long.
    if (hovered === n.id && !n.bundle) return caption(n);
    if (n.bundle && filtersOn) {
      const pass = members(n), total = n.bundle.members.length;
      if (pass < total) return `+${pass.toLocaleString()} of ${total.toLocaleString()} ${typeLabel(n.bundle.type as Entity["type"]).toLowerCase()}`;
    }
    const g = membersOf.get(n.id);
    if (g) return `${short(n.label, 24)} (${g.length} roles)`;
    return !n.bundle && (sameName.get(n.label) ?? 0) > 1 ? `${short(caption(n), 24)} · ${typeName(n.entity!)}` : short(caption(n), 28);
  };
  // Stacks: rings only when objects of an imported stack are shown.
  const instanceById = useMemo(() => new Map(catalog.bundle.instances.map((i) => [i.id, i])), [catalog]);
  const stackOfNode = (n: Node) => (n.entity ? originOf(instanceById.get(n.entity.instance)) : undefined);
  const ringKeys = [...new Map(list.map(stackOfNode).filter((x): x is { key: string; name: string } => !!x && !!x.key).map((x) => [x.key, x.name]))].sort((a, b) => a[1].localeCompare(b[1]));
  const ringOf = new Map(ringKeys.map(([k], i) => [k, STACK_RINGS[i % STACK_RINGS.length]]));
  const hasSame = links.some((e) => e.kind === "same machine");
  // Arrows into each object (the way they are drawn).
  const arrowsInto = new Map<string, number>();
  for (const e of links) {
    if (e.kind === "same machine") continue;
    const t = flips(e.kind) ? (e.source as Node).id : (e.target as Node).id;
    arrowsInto.set(t, (arrowsInto.get(t) ?? 0) + 1);
  }
  const linkKeys = new Set(links.map((e) => `${(e.source as Node).id}>${(e.target as Node).id}`));
  // Every link labelled only when few are drawn (or zoomed in): many labels pile up on hubs.
  const v = viewRef.current;
  const inView = (x: number, y: number) => { const sx = x * v.k + v.x, sy = y * v.k + v.y; return sx >= 0 && sx <= W && sy >= 0 && sy <= H; };
  const onScreen = v.k >= 1.6 ? links.reduce((c, e) => c + (inView((((e.source as Node).x ?? 0) + ((e.target as Node).x ?? 0)) / 2, (((e.source as Node).y ?? 0) + ((e.target as Node).y ?? 0)) / 2) ? 1 : 0), 0) : Infinity;
  const labelAll = linkLabelRule(links.length, onScreen, v.k);
  // The selected object's links: each labelled when 15 or fewer, else the first of each kind.
  const focusLinks = focus ? links.filter((e) => (e.source as Node).id === focus || (e.target as Node).id === focus) : [];
  const focusLabelled = new Set<string>();
  if (focusLinks.length <= 15) for (const e of focusLinks) focusLabelled.add(e.key);
  else { const said = new Set<string>(); for (const e of focusLinks) { const k = e.kinds.join(","); if (!said.has(k)) { said.add(k); focusLabelled.add(e.key); } } }
  // The types drawn, with their area, for the key.
  const keyOrder = useRef<string[]>([]);
  const typeKey = (() => {
    const m = new Map<string, [string, number, string]>();
    for (const n of list) {
      const t = n.entity?.type ?? n.bundle?.type ?? n.cluster?.type;
      if (!t) continue;
      // A bundle or a group counts its members.
      const k = n.bundle ? n.bundle.members.length : n.cluster ? n.cluster.members.length : 1;
      const g = m.get(t);
      if (g) g[1] += k; else m.set(t, [t, k, n.stage]);
    }
    for (const t of hiddenTypes) if (!m.has(t)) m.set(t, [t, 0, model.stageOf({ type: t } as Entity) ?? model.stages[0].id]);
    // Most first; a type switched off keeps its place, so selecting it again is where it was.
    const out = [...m.values()].filter(([t]) => !hiddenTypes.has(t)).sort((a, b) => b[1] - a[1]);
    const prev = keyOrder.current;
    const off = [...hiddenTypes].filter((t) => m.has(t)).sort((a, b) => (prev.indexOf(a) + 1 || 1e9) - (prev.indexOf(b) + 1 || 1e9));
    for (const t of off) { const i = prev.indexOf(t); out.splice(i < 0 ? out.length : Math.min(i, out.length), 0, m.get(t)!); }
    return out;
  })();
  useEffect(() => { keyOrder.current = typeKey.map(([t]) => t); });
  // The Types, Links and Download menus float over the graph: a tap outside or Escape
  // closes them, so they never sit on top of the toolbar they opened from.
  useEffect(() => {
    const open = () => [...document.querySelectorAll<HTMLDetailsElement>("details.bloom-types[open], details.bloom-download[open]")];
    const onDown = (e: PointerEvent) => { for (const d of open()) if (!d.contains(e.target as globalThis.Node)) d.open = false; };
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      for (const d of open()) {
        if (!d.contains(document.activeElement)) { d.open = false; continue; }
        d.open = false; d.querySelector("summary")?.focus(); e.stopPropagation();
      }
    };
    // Opened near an edge of the window (Download sits at the left on a phone), the menu opens
    // towards the side with room rather than off the screen.
    const onToggle = (e: Event) => {
      const d = e.target as HTMLElement;
      if (!(d instanceof HTMLDetailsElement) || !d.open || !d.matches(".bloom-types, .bloom-download")) return;
      delete d.dataset.side;
      const menu = d.querySelector<HTMLElement>(":scope > :not(summary)"); if (!menu) return;
      const r = menu.getBoundingClientRect(), w = document.documentElement.clientWidth;
      if (r.left < 4) d.dataset.side = "left"; else if (r.right > w - 4) d.dataset.side = "right";
      // Opened at the foot of the screen (Types on a phone): scrolled up into view, not left unseen.
      if (r.bottom > window.innerHeight) menu.scrollIntoView({ block: "nearest" });
    };
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey);
    document.addEventListener("toggle", onToggle, true);
    return () => { document.removeEventListener("pointerdown", onDown); document.removeEventListener("keydown", onKey); document.removeEventListener("toggle", onToggle, true); };
  }, []);
  const badges = model.badgeOf ? list.filter((n) => n.entity && model.badgeOf!(n.entity)).length : 0;
  const radii = new Map(list.map((n) => [n.id, radius(n, model.sizedStage, model.sizeRef)]));
  // Zoomed out (or on a small screen), labels keep about their size on screen: they take more
  // room, so fewer fit, rather than all shrinking to unreadable. Up to 5 times, so a phone
  // (the graph drawn at about a fifth) still reads them at about 11 px.
  const screenScale = viewRef.current.k * ((svg.current?.getBoundingClientRect().width || W) / W);
  labelScale.current = Math.round(Math.min(5, Math.max(1, 1 / screenScale)) * 10) / 10;
  /** The radius (graph units) that is about 12 px on screen, for a tap target; at most 40. */
  const tapR = Math.min(40, 12 / Math.max(0.05, screenScale));
  // Labels keep clear of the rings around an object too.
  const outer = new Map(list.map((n) => [n.id, radii.get(n.id)! + (n.entity && ringOf.has(stackOfNode(n)?.key ?? "") ? 9.5 : membersOf.has(n.id) ? 6 : 0)]));
  // Every object is named where there is room. First: the object in focus, its neighbours
  // when few, bundles, highlighted objects and the most connected; then the rest by size. A
  // label with no room shows on hover; the selected object always keeps its own.
  const nearSel = new Set<string>(selShown ? [selShown] : []);
  if (selShown) for (const e of links) { const a = (e.source as Node).id, b = (e.target as Node).id; if (a === selShown) nearSel.add(b); if (b === selShown) nearSel.add(a); }
  const prio = new Set(list.filter((n) => !context.has(n.id)).filter((n) => n.id === selShown || list.length <= 30 || !!n.bundle || marked(n)
    || (nearSel.has(n.id) && nearSel.size <= 16) || ((model.sizedStage === "*" || n.stage === model.sizedStage) && n.weight >= maxW * 0.3)).map((n) => n.id));
  // A group always keeps its label ("145 roles"): there are few, and each stands for many.
  drawn.current = { list, links, r: outer, keep: new Set([...(selShown ? [selShown] : []), ...list.filter((n) => n.cluster).map((n) => n.id)]), prio };
  // Labels follow what is drawn: placed again once the layout is still, when what is shown,
  // where, or which labels changed (not on hover).
  const placedFor = useRef("");
  useEffect(() => {
    if (fitAfterDraw.current) { fitAfterDraw.current = false; refitAfterPlace.current = Date.now() + 1500; fitRef.current(); }
  });
  useEffect(() => {
    if ((sim.current?.alpha() ?? 0) >= 0.05) return;
    const sig = `${labelScale.current}|${selShown}|${mark}|${[...prio].join()}|${links.length}|${[...labelEls.current.keys()].join()}|${list.map((n) => `${n.id}@${Math.round(n.x ?? 0)},${Math.round(n.y ?? 0)}`).join()}`;
    if (sig === placedFor.current) return;
    placedFor.current = sig;
    placeLabels();
  });
  // The frame resized (window, panel, phone turned): labels keep their size on screen, so the
  // drawing is placed and fitted again, unless the person has set the view themselves.
  useEffect(() => {
    const el = svg.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    let width = el.getBoundingClientRect().width;
    const ro = new ResizeObserver(() => {
      const w = el.getBoundingClientRect().width;
      if (Math.abs(w - width) < 2) return;
      width = w;
      if (userView.current || !nodes.current.size) return;
      refitAfterPlace.current = Date.now() + 1500;
      placedFor.current = "";
      fitRef.current();
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const openCluster = (id: string) => {
    const c = clusterNodes.current.get(id)?.cluster;
    if (c) { setOpenClusters((o) => new Set([...o, c.key])); record(["c", c.key]); restart(); }
  };
  const expandShown = (id: string) => {
    if (clusterNodes.current.has(id)) { openCluster(id); return; }
    for (const m of membersOf.get(id) ?? [nodes.current.get(id)!]) if (m) { record(["e", m.id]); expand(m.id); }
  };
  const foldShown = (id: string) => { record(["f", id]); fold(id); };
  const hideShown = (id: string) => {
    // Focus goes on to a neighbour (or the start, or the graph), not lost to the page with
    // the object and its panel.
    let next: string | undefined;
    for (const e of edges.current.values()) {
      const s = (e.source as Node).id ?? (e.source as string), t = (e.target as Node).id ?? (e.target as string);
      if (s === id && nodes.current.has(t)) { next = t; break; }
      if (t === id && nodes.current.has(s)) { next = s; break; }
    }
    if (!next && startId && startId !== id && nodes.current.has(startId)) next = startId;
    const hadFocus = !!document.activeElement && (svg.current?.contains(document.activeElement) || !!document.activeElement.closest(".bloom-panel"));
    record(["h", id]); hide(id);
    if (!hadFocus) return;
    requestAnimationFrame(() => {
      const el = next ? nodeEls.current.get(next) : undefined;
      if (el) { setSelected(next); el.focus(); } else svg.current?.focus();
    });
  };

  // Objects hidden one by one (Hide, Delete) come back all together: the graph is built again
  // from its steps, less the hiding ones, keeping what was expanded, pinned and selected.
  // Every object drawn, on its own or in a bundle: the panel says a relationship is all shown.
  const drawnIds = new Set<string>();
  for (const n of nodes.current.values()) { if (n.entity) drawnIds.add(n.entity.id); for (const m of n.bundle?.members ?? []) drawnIds.add(m.id); }
  const hiddenOnes = steps.filter((st) => st[0] === "h").length;
  const showHidden = () => {
    if (!first) return;
    const kept = trail.current.filter((st) => st[0] !== "h");
    const sel = selected;
    begin(first);
    replay({ steps: kept, pins, sel: sel ?? "" });
  };
  const showHiddenBtn = hiddenOnes > 0 && (
    <button type="button" className="btn btn-small" onClick={showHidden} title="Bring back the objects hidden with Hide or Delete">Show hidden ({hiddenOnes})</button>
  );

  const narrow = useNarrow();
  const phone = useNarrow("(max-width: 600px)");
  // A drawer (closed until asked) where the graph floats its toolbar; else open on wide screens.
  const drawer = !!model.flowToggle;
  const [moreOpen, setMoreOpen] = useState(() => !narrow && !drawer);
  useEffect(() => { if (!narrow && !drawer) setMoreOpen(true); }, [narrow, drawer]);
  // A new layout: lay out again (not on the first draw).
  const laidOutAs = useRef(layout);
  useEffect(() => {
    if (laidOutAs.current === layout) return;
    laidOutAs.current = layout;
    for (const n of nodes.current.values()) if (n.id !== startId) { n.fx = undefined; n.fy = undefined; }
    const st = startId ? nodes.current.get(startId) : undefined;
    if (st) { st.fx = layout === "areas" ? stageX(model, st) : W / 2; st.fy = H / 2; }
    fitWhenSettled.current = true;
    restart();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout]);
  const arrowNow = model.flowToggle && !flowArrows
    ? "each arrow points the way the relationship is stored, as Cypher matches it: (search)-[:reads]->(index)"
    : model.arrowText;

  const onKey = (e: React.KeyboardEvent, n: Node) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSelected(n.id); }
    else if (e.key === "+" || e.key === "=") { e.preventDefault(); expandShown(n.id); }
    else if (e.key === "-") { e.preventDefault(); foldShown(n.id); }
    else if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); hideShown(n.id); }
    else if (e.key.startsWith("Arrow")) {
      // To the nearest object that way: its linked objects first.
      e.preventDefault();
      const linked = new Set<string>();
      for (const l of drawn.current.links) { const a = (l.source as Node).id, b = (l.target as Node).id; if (a === n.id) linked.add(b); if (b === n.id) linked.add(a); }
      const pt = (m: Node) => ({ id: m.id, x: m.x ?? 0, y: m.y ?? 0 });
      const to = nearestInDirection(pt(n), drawn.current.list.map(pt), e.key, linked);
      if (to) nodeEls.current.get(to)?.focus();
    }
  };

  // A file of the graph: a title, the graph (in view, or all of it) and its key under it.
  const canvasRef = useRef<HTMLDivElement>(null);
  const download = (format: "png" | "svg", whole: boolean) => {
    if (!svg.current) return;
    const box = whole ? graphBox() : null;
    const startName = first ? first.displayName ?? first.name : undefined;
    const key = [...(canvasRef.current?.querySelectorAll<HTMLElement>(".bloom-type-key li, .bloom-key li") ?? [])].flatMap((li) => {
      const icon = li.querySelector("svg");
      // The words without the type's code (the icon is the mark; the code is on it in the graph).
      const words = [...(li.querySelector("button") ?? li).childNodes]
        .filter((c) => !(c instanceof Element && (c.matches("svg") || c.classList.contains("bloom-key-mark"))))
        .map((c) => c.textContent ?? "").join(" ").replace(/\s+/g, " ").trim();
      return icon ? [{ icon, text: words }] : [];
    });
    const shownNow = list.length - context.size;
    const built = catalog.bundle.generatedAt ? ` · catalog of ${new Date(catalog.bundle.generatedAt).toLocaleString()}` : "";
    const opts = {
      title: `${model.name} graph${seededRef.current ? ": query results" : startName ? `, from ${startName}` : ""}`,
      subtitle: `${shownNow.toLocaleString()} object${shownNow === 1 ? "" : "s"} shown${clustered ? ` (${clustered.toLocaleString()} in groups)` : ""}${built}`,
      key,
      whole: box && stage.current ? { box, stage: stage.current } : undefined,
    };
    const name = `delvecat-${model.name.toLowerCase().replace(/\s+/g, "-")}-graph`;
    if (format === "svg") downloadSvg(svg.current, name, opts);
    else downloadPng(svg.current, name, opts).catch((e) => setNote(String(e)));
  };

  // Pins, downloads and the stages shown: in the toolbar, or folded with the filters on phones.
  const toolsAndStages = (
    <>
        <button type="button" className="btn btn-small" onClick={() => { for (const n of nodes.current.values()) { n.fx = undefined; n.fy = undefined; } setPins({}); sim.current?.alpha(0.5).restart(); }}>Release pins</button>
        <span className="bloom-legend" role="group" aria-label="Show stages">
          {counts.map(([s, n, shown]) => (
            <label key={s} className="bloom-legend-item">
              <input type="checkbox" checked={!hidden.has(s)} onChange={(e) => setHidden((h) => { const x = new Set(h); if (e.target.checked) x.delete(s); else x.add(s); return x; })} />
              {stageDef(s)?.shape && <svg width="16" height="16" viewBox="-9 -9 18 18" aria-hidden="true"><Shape def={stageDef(s)} r={7} /></svg>}
              {stageDef(s)?.label} <span className="muted">{n === shown ? n.toLocaleString() : `${shown.toLocaleString()} of ${n.toLocaleString()}`}</span>
            </label>
          ))}
        </span>
    </>
  );

  // On a phone the search and Fit stay above the graph; the rest folds in with the filters
  // (pinch to zoom), so the graph starts on the first screen.
  const secondary = (
    <>
        <label className="fb-field bloom-sel bloom-layout"><span className="fb-label">Layout</span>
          <select value={layout} onChange={(e) => {
            // A new layout lays everything out again: pins go, so ask first when there are some.
            const pinned = Object.keys(pins).length;
            if (pinned && !window.confirm(`A new layout releases the ${pinned.toLocaleString()} object${pinned === 1 ? "" : "s"} you pinned. Change the layout?`)) return;
            setPins({});
            setLayout(e.target.value as typeof layout);
          }}>
            <option value="areas">Areas</option>
            <option value="force">Force</option>
            <option value="flow">Data flow</option>
          </select>
        </label>
        {model.flowToggle && (
          <label className="sort" title="Off: arrows as the relationships are stored, as Cypher matches them">
            <input type="checkbox" checked={flowArrows} onChange={(e) => setFlowArrows(e.target.checked)} /> Arrows the way data flows
          </label>
        )}
        <button type="button" className="btn btn-small" title="Copy a link that opens this graph as it is: what was expanded, pins, layout and filters"
          onClick={() => { const url = window.location.href; navigator.clipboard?.writeText(url).then(() => setNote("Link copied: it opens this graph as it is now."), () => window.prompt("Link to this graph", url)); }}>Copy link</button>
        <details className="bloom-download">
          <summary className="btn btn-small">Download</summary>
          <div className="bloom-download-menu" role="group" aria-label="Download the graph, with its title and key">
            {(["png", "svg"] as const).flatMap((f) => ([false, true] as const).map((whole) => (
              <button key={`${f}${whole}`} type="button" className="link-btn" onClick={(e) => { (e.currentTarget.closest("details") as HTMLDetailsElement).open = false; download(f, whole); }}>
                {f.toUpperCase()}: {whole ? "the whole graph" : "what is in view"}
              </button>
            )))}
          </div>
        </details>
    </>
  );
  const toolbar = (
    <div className={`topo-toolbar${drawer ? " bloom-float-bar" : ""}`}>
        <SearchBox find={findStart} placeholder={model.searchHint ?? "Start from…"}
          label="Find an object to start from" listLabel="Objects to start from"
          onPick={(m) => { setStart(m.id); begin(m); }}
          render={(m) => <>{m.displayName ?? m.name} <span className="muted small">{typeName(m)}</span><StackTag instance={m.instance} /></>} />
        <button type="button" className="btn btn-small" onClick={fit}>Fit</button>
        {!phone && <>
        <button type="button" className="btn btn-small" onClick={() => first && begin(first)}>Start again</button>
        {showHiddenBtn}
        <button type="button" className="btn btn-small" onClick={() => zoom(1.25)} aria-label="Zoom in">+</button>
        <button type="button" className="btn btn-small" onClick={() => zoom(0.8)} aria-label="Zoom out">−</button>
        </>}
        {!phone && secondary}
        {!narrow && !drawer && toolsAndStages}
    </div>
  );

  return (
    <div className="bloom">
      {!drawer && toolbar}
      {/* On phones the graph comes first (R-47): its filters and tools fold away, open on request. */}
      {drawer && narrow && <div className="bloom-float">{toolbar}</div>}
      <details className={`bloom-more${drawer ? " drawer" : ""}`} open={moreOpen} onToggle={(e) => setMoreOpen((e.currentTarget as HTMLDetailsElement).open)}>
        <summary className="btn btn-small">Filters and tools{filtersOn || hidden.size || hiddenOnes ? " (some on)" : ""}</summary>
        {phone && <div className="topo-toolbar">
          <button type="button" className="btn btn-small" onClick={() => first && begin(first)}>Start again</button>
          {showHiddenBtn}
          {secondary}
        </div>}
        {(narrow || drawer) && <div className="topo-toolbar">{toolsAndStages}</div>}
        <div className="topo-toolbar bloom-filters" role="group" aria-label="Filters">
        <details className="bloom-types">
          <summary className="btn btn-small">Types{hiddenTypes.size ? ` (${hiddenTypes.size} hidden)` : ""}</summary>
          <div className="bloom-types-list">
            {typeCounts.map(([t, n]) => (
              <label key={t}><input type="checkbox" checked={!hiddenTypes.has(t)}
                onChange={(e) => setHiddenTypes((h) => { const x = new Set(h); if (e.target.checked) x.delete(t); else x.add(t); return x; })} />
                {" "}<span className="bloom-key-mark" aria-hidden="true">{typeCode(t, typeLabel(t as Entity["type"]))}</span> {typeLabel(t as Entity["type"])} <span className="muted">{n.toLocaleString()}</span></label>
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
        {(stacks.length > 1 || !!stack) && (
          <label className={`fb-field bloom-sel${stack ? " on" : ""}`}><span className="fb-label">Stack</span>
            <select value={stack} onChange={(e) => setStack(e.target.value)}>
              <option value="">Every stack</option>
              {byLabel(stacks, (x) => catalog.bundle.instances.find((i) => i.id === x)?.name ?? x).map((x) => <option key={x} value={x}>{catalog.bundle.instances.find((i) => i.id === x)?.name ?? x}</option>)}
            </select>
          </label>
        )}
        {(apps.length > 1 || !!app) && (
          <label className={`fb-field bloom-sel${app ? " on" : ""}`}><span className="fb-label">App</span>
            <select value={app} onChange={(e) => setApp(e.target.value)}>
              <option value="">Any app</option>
              {byLabel(apps, String).map((x) => <option key={x} value={x}>{x}</option>)}
            </select>
          </label>
        )}
        {model.sizeFilter && (
          <label className={`fb-field bloom-sel${minDaily ? " on" : ""}`}><span className="fb-label">{model.sizeFilter.label}</span>
            <select value={minDaily} onChange={(e) => setMinDaily(Number(e.target.value))}>
              <option value={0}>{model.sizeFilter.any}</option>
              {model.sizeFilter.values.map((v) => <option key={v} value={v}>{model.sizeFilter!.option(new Intl.NumberFormat(undefined, { notation: "compact" }).format(v))}</option>)}
            </select>
          </label>
        )}
        {model.sameMachine && <label className="sort"><input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} /> Group machines</label>}
        <label className="sort"><input type="checkbox" checked={problems} onChange={(e) => setProblems(e.target.checked)} /> Only with health problems</label>
        <input type="search" className="bloom-mark" placeholder="Highlight…" value={mark} onChange={(e) => setMark(e.target.value)} aria-label="Highlight objects whose name contains" />
        {/* How many it highlights: a word that matches nothing would otherwise just grey the graph. */}
        {mark.trim() !== "" && <span className="muted small" role="status">{markedCount ? `${markedCount.toLocaleString()} highlighted` : "No object shown matches"}</span>}
        <span className="muted small" role="status">
          {(list.length - context.size).toLocaleString()} of {all.length.toLocaleString()} shown
          {context.size > 0 && ` · ${context.size.toLocaleString()} greyed: hidden by a filter, kept to show how the rest connects`}
          {unreachable > 0 && ` · ${unreachable.toLocaleString()} left out: reached only through a hidden link type`}
          {clustered > 0 && ` · ${clustered.toLocaleString()} grouped by type to keep it readable (open a group to see them)`}
        </span>
        {(filtersOn || mark) && <button type="button" className="link-btn small" onClick={clearFilters}>Clear filters</button>}
      </div>
      </details>
      <div className="bloom-body">
        <div ref={canvasRef} className={`bloom-canvas${drawer && !narrow ? " floating" : ""}`}>
        {/* Over the graph, not above it: the graph does not jump when it shows. */}
        {/* The graph's own frame: notes and the path strip sit over its foot, not over the key. */}
        <div className="bloom-frame">
        {missingStart && !note && (
          <p className="notice small bloom-note" role="status">
            This catalog has no object “{missingStart}”, so the graph starts from {first ? (first.displayName ?? first.name) : "nothing"} instead.
            <button type="button" className="link-btn" onClick={() => setMissingStart(undefined)} aria-label="Dismiss">×</button>
          </p>
        )}
        {note && (
          <p className="notice small bloom-note" role="status">{note}
            <button type="button" className="link-btn" onClick={() => setNote(null)} aria-label="Dismiss">×</button>
          </p>
        )}
        {/* A path found: its objects in order, in a strip over the foot of the graph (select one to see it). */}
        {path && (
          <ol className="bloom-path-strip small" aria-label="Path">
            {[...path.ids].map((id, i) => {
              const n = nodes.current.get(id);
              const t = n?.entity?.type;
              return (
                <li key={id}>
                  {i > 0 && <span aria-hidden="true" className="muted">→</span>}
                  <button type="button" className={`bloom-path-step${selShown === id ? " on" : ""}`} onClick={() => setSelected(id)}>
                    {t && <svg className="type-mark" width="14" height="14" viewBox="-8 -8 16 16" aria-hidden="true"><Shape type={t} r={6} /></svg>}
                    {short(path.names[i] ?? id, 24)}
                  </button>
                </li>
              );
            })}
            <li><button type="button" className="link-btn" onClick={clearPath} aria-label="Clear the path">×</button></li>
          </ol>
        )}
        {/* Wide screens: the toolbar floats over the top of the graph, as Neo4j Browser does. */}
        {drawer && !narrow && <div className="bloom-float">{toolbar}</div>}
        <svg ref={svg} tabIndex={-1} className="bloom-svg" viewBox={`0 0 ${W} ${H}`} role="group" aria-label={`${model.name} graph: select an object, expand it to see what it connects to`}
          onPointerDown={(e) => onDown(e)} onPointerMove={onMove} onPointerUp={onUp} onPointerCancel={onUp} onPointerLeave={onUp} onWheel={onWheel}>
          <defs>
            <marker id="bloom-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" className="bloom-arrowhead" /></marker>
          </defs>
          <g ref={stage} transform={viewTransform(viewRef.current)} style={{ ["--label-size" as string]: `${11 * labelScale.current}px` }}>
            {/* Each stage's column, faintly, behind the objects. */}
            {model.stages.filter((st) => list.some((n) => n.stage === st.id)).map((st, i) => (
              <rect key={st.id} className={`bloom-column${i % 2 ? " alt" : ""}`} x={(st.x * 0.84 + 0.08) * W - 0.06 * W} y={-4 * H} width={0.12 * W} height={9 * H}><title>{st.label}</title></rect>
            ))}
            {links.map((e) => {
              let s = e.source as Node, t = e.target as Node;
              // Stored direction; data links the way data flows when asked (flowArrows).
              if (flips(e.kind)) [s, t] = [t, s];
              const rt = radius(t, model.sizedStage, model.sizeRef) + 3;
              const on = focus && (near.has(s.id) && near.has(t.id)) && (s.id === focus || t.id === focus);
              const same = e.kind === "same machine";
              const onPath = !!path?.keys.has(e.key);
              // A link the other way between the same two objects: both curve apart.
              const curve = linkKeys.has(`${(e.target as Node).id}>${(e.source as Node).id}`);
              // Many arrows into one object would pile up at its edge: theirs go mid-link.
              const busy = !same && !curve && (arrowsInto.get(t.id) ?? 0) > BUSY_ARROWS;
              const ref = (el: SVGPathElement | null) => { if (el) linkEls.current.set(e.key, { el, s, t, rt, curve, busy }); else linkEls.current.delete(e.key); };
              const cls = `bloom-link${on || onPath ? " on" : ""}${onPath ? " path" : ""}${hovered && !on && !onPath ? " dim" : ""}${same ? " same" : ""}${flowArrows && model.reversed?.(e.kind) && model.flowToggle ? " flow" : ""}`;
              // The relationship in its own direction, whichever way the arrow points.
              const title = <title>{`${(e.source as Node).label} ${e.kinds.join(", ")} ${(e.target as Node).label}${e.inferred ? " (matched by name, not reported by Splunk)" : ""}`}</title>;
              // Its type written on it (as Neo4j does): on the selected object's links, and on
              // every link when few are shown or zoomed in.
              const labelled = !same && (onPath || (on ? focusLabelled.has(e.key) : labelAll));
              return (
                <g key={e.key}>
                  <path ref={ref} d={linkPath(s, t, rt, curve, busy)} className={cls} fill="none"
                    markerEnd={same || busy ? undefined : "url(#bloom-arrow)"} markerMid={busy ? "url(#bloom-arrow)" : undefined}>{title}</path>
                  {labelled && (
                    <text ref={(el) => { if (el) linkLabelEls.current.set(e.key, el); else linkLabelEls.current.delete(e.key); }}
                      className={`bloom-link-label${on || onPath ? " on" : ""}`} transform={linkLabelAt(s, t, curve)} textAnchor="middle" dy={-3}>
                      {e.kinds.join(", ")}
                    </text>
                  )}
                </g>
              );
            })}
            {/* The object in focus last: drawn over the others, its label too. */}
            {[...list.filter((n) => n.id !== selShown), ...list.filter((n) => n.id === selShown)].map((n) => {
              const r = radii.get(n.id)!;
              const hitR = Math.max(r, tapR);
              const dim = mark.trim() ? !marked(n) && n.id !== selShown : !!hovered && !near.has(n.id) && !path?.ids.has(n.id);
              const first = prio.has(n.id);
              const group = membersOf.get(n.id);
              const name = n.cluster ? `Group of ${n.label}` : n.bundle ? n.label : group ? `Machine ${n.label}: ${group.map((m) => typeName(m.entity!)).join(", ")}` : `${typeName(n.entity!)}: ${n.label}${multiStack && n.entity?.instance ? ` on ${n.entity.instance}` : ""}`;
              const badge = n.entity && model.badgeOf?.(n.entity);
              const ring = n.entity && ringOf.get(stackOfNode(n)?.key ?? "");
              return (
                <g key={n.id} ref={(el) => { if (el) nodeEls.current.set(n.id, el); else nodeEls.current.delete(n.id); }} transform={`translate(${n.x ?? 0},${n.y ?? 0})`} tabIndex={n.id === tabStop ? 0 : -1} role="button"
                  aria-label={`${name}${n.bundle || n.cluster ? ". Press plus to open" : n.expanded ? ", expanded" : ". Press plus to expand"}`}
                  aria-pressed={n.id === selShown}
                  className={`bloom-node${context.has(n.id) ? " context" : ""}${n.id === selShown ? " selected" : ""}${path?.ids.has(n.id) ? " on-path" : ""}${dim ? " dim" : ""}${n.fx != null ? " pinned" : ""}`}
                  onPointerDown={(e) => onDown(e, n.id)} onDoubleClick={(e) => { e.stopPropagation(); expandShown(n.id); }}
                  onPointerEnter={() => setHover(n.id)} onPointerLeave={() => setHover(undefined)}
                  onFocus={() => setHover(n.id)} onBlur={() => setHover(undefined)} onKeyDown={(e) => onKey(e, n)}>
                  <title>{`${name}${n.entity && model.weightText(n.entity) ? ` · ${model.weightText(n.entity)}` : ""}${ring ? ` · ${stackOfNode(n)!.name}` : ""}${badge ? `. ${badge.title}` : ""}${context.has(n.id) ? ". Hidden by a filter: shown greyed to keep its links" : ""}`}</title>
                  {/* Under the mark, about 24 px across on screen: small objects (a phone, a big graph) can still be tapped. */}
                  {hitR > r + 1 && <circle className="bloom-hit" r={hitR} />}
                  {ring && <circle className="bloom-stack-ring" r={r + 8} strokeDasharray={ring} />}
                  {group && <circle className="bloom-machine-ring mark-ring" r={r + 4.5} style={markStyle(n.entity!.type) as React.CSSProperties} />}
                  <Shape def={stageDef(n.stage)} type={n.entity?.type ?? n.bundle?.type ?? n.cluster?.type} r={r} bundle={!!n.bundle || !!n.cluster} />
                  {n.cluster && <text className="bloom-bundle-count" textAnchor="middle" dy="4">{n.cluster.members.length > 99 ? "99+" : n.cluster.members.length}</text>}
                  {n.entity && <text className="bloom-type-mark mark-ink" style={markStyle(n.entity.type) as React.CSSProperties} textAnchor="middle" dy="3.5">{group ? "M" : typeCode(n.entity.type, typeName(n.entity))}</text>}
                  {badge && <g className="bloom-badge" transform={`translate(${-r * 0.85},${-r * 0.85})`}><circle r={6} /><text textAnchor="middle" dy="3.5">{badge.text}</text></g>}
                  {n.bundle && <text className="bloom-bundle-count" textAnchor="middle" dy="4">{members(n) > 99 ? "99+" : members(n)}</text>}
                  {!n.bundle && !n.cluster && !n.expanded && <circle className="bloom-unexpanded" cx={r * 0.8} cy={-r * 0.8} r={3} />}
                  <text ref={(el) => { if (el) labelEls.current.set(n.id, el); else labelEls.current.delete(n.id); }} className={`bloom-label${first ? "" : " bloom-label-off"}`} x={r + 4} y={4}>{labelOf(n)}</text>
                </g>
              );
            })}
          </g>
        </svg>
        </div>
        {typeKey.length > 0 && (
          <ul className="bloom-type-key small" aria-label="Types shown (select one to hide or show it)">
            {typeKey.map(([t, n, st]) => {
              const off = hiddenTypes.has(t);
              return (
                <li key={t}>
                  <button type="button" className={`bloom-type-chip${off ? " off" : ""}`} aria-pressed={!off}
                    onClick={() => setHiddenTypes((h) => { const x = new Set(h); if (x.has(t)) x.delete(t); else x.add(t); return x; })}
                    title={`${off ? "Show" : "Hide"} ${pluralTypeLabel(t as Entity["type"]).toLowerCase()}`}>
                    <svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true">
                      <Shape def={stageDef(st)} type={t} r={7} />
                    </svg>
                    <span className="bloom-key-mark" aria-hidden="true">{typeCode(t, typeLabel(t as Entity["type"]))}</span>
                    {typeLabel(t as Entity["type"])} <span className="muted">{n.toLocaleString()}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
        <ul className="bloom-key small muted" aria-label="Key">
          <li><svg width="30" height="10" aria-hidden="true"><line x1="2" y1="5" x2="22" y2="5" className="bloom-link" markerEnd="url(#bloom-arrow)" /></svg> {arrowNow ?? "a link (hover it for the relationship)"}</li>
          {!!model.flowToggle && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={6} className="bloom-key-dot" /><circle className="bloom-unexpanded key" cx={5} cy={-5} r={3} /></svg> not expanded yet (shown on hover)</li>}
          {(hasSame || grouped) && <li><svg width="30" height="10" aria-hidden="true"><line x1="2" y1="5" x2="28" y2="5" className="bloom-link same" /></svg> same machine: the names match (Splunk does not say so)</li>}
          {context.size > 0 && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={6} className="bloom-key-context" /></svg> greyed: hidden by a filter, kept to show the link</li>}
          {membersOf.size > 0 && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={7.5} className="bloom-machine-ring" /><circle r={4} className="bloom-key-dot" /></svg> M: a machine, its roles drawn as one</li>}
          {model.sizeText && <li><svg width="26" height="18" viewBox="-13 -9 26 18" aria-hidden="true"><circle cx={-8} r={3} className="bloom-key-dot" /><circle cx={4} r={7} className="bloom-key-dot" /></svg> size: {model.sizeText}</li>}
          {clustered > 0 && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={7} className="bloom-shape bloom-bundle" /></svg> a group of one type (open it to see them)</li>}
          {badges > 0 && <li><svg width="14" height="14" viewBox="-7 -7 14 14" aria-hidden="true" className="bloom-badge"><circle r={6} /><text textAnchor="middle" dy="3.5">?</text></svg> a name several machines have: not linked</li>}
          {ringKeys.length > 0 && <li>No ring: built here</li>}
          {ringKeys.map(([k, name]) => <li key={k}><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={7.5} className="bloom-stack-ring" strokeDasharray={ringOf.get(k)} /></svg> imported from {name}</li>)}
        </ul>
        </div>
        <aside className="bloom-panel" aria-label="Selected object">
          {sel ? (
            <>
              <span className="type-badge">{sel.cluster ? "Group" : sel.bundle ? "Bundle" : typeName(sel.entity!)}</span>
              <Heading className="bloom-title">{sel.cluster || sel.bundle ? sel.label : sel.entity!.displayName ?? sel.entity!.name}</Heading>
              {sel.cluster && (
                <div className="small">
                  <p className="muted">Grouped to keep the graph readable: more than {CLUSTER_ABOVE} objects are shown.</p>
                  <button type="button" className="btn btn-small btn-primary" onClick={() => openCluster(sel.id)}>Show all {sel.cluster.members.length.toLocaleString()}</button>
                  <p className="muted">{sel.cluster.members.slice(0, 8).map((m) => m.label).join(", ")}{sel.cluster.members.length > 8 ? "…" : ""}</p>
                </div>
              )}
              <p className="small muted">{stageDef(sel.stage)?.label}{sel.entity && model.weightText(sel.entity) ? ` · ${model.weightText(sel.entity)}` : ""}{sel.entity?.instance ? ` · ${instanceById.get(sel.entity.instance)?.name ?? sel.entity.instance}` : ""}</p>
              <div className="bloom-actions">
                <button type="button" className="btn btn-small btn-primary" onClick={() => expandShown(sel.id)} disabled={!sel.bundle && (membersOf.get(sel.id) ?? [sel]).every((m) => m.expanded)}>
                  {sel.bundle ? `Open ${Math.min(OPEN_AT_ONCE, sel.bundle.members.length)}` : sel.expanded ? "Expanded" : "Expand"}
                </button>
                {sel.expanded && <button type="button" className="btn btn-small" onClick={() => foldShown(sel.id)}>Fold</button>}
                <button type="button" className="btn btn-small" onClick={() => hideShown(sel.id)}>Hide</button>
                {sel.entity && <button type="button" className="btn btn-small" onClick={() => { setStart(sel.id); begin(sel.entity!); }}>Start here</button>}
              </div>
              {sel.entity && <p className="small"><Link to={model.pageOf?.(sel.entity) ?? entityPath(sel.entity.id)}>Open its page</Link></p>}
              {sel.entity && (
                <div className="bloom-path small">
                  <SearchBox find={findTarget} placeholder="How is it connected to…"
                    label={`Find a path from ${sel.entity.displayName ?? sel.entity.name} to`} listLabel="Objects to find a path to"
                    onPick={(m) => findPath(sel.entity!, m)}
                    render={(m) => <>{m.displayName ?? m.name} <span className="muted small">{typeName(m)}</span><StackTag instance={m.instance} /></>} />
                  {/* One status, always there, so what is found is announced. */}
                  <p className="visually-hidden" role="status">
                    {pathNote ?? (path ? `Path, ${path.names.length - 1} link${path.names.length === 2 ? "" : "s"}: ${path.names.join(" then ")}` : justCleared ? "Path cleared." : "")}
                  </p>
                  {pathNote && <p className="muted" aria-hidden="true">{pathNote}</p>}
                  {path && (
                    <p><strong>Path</strong> ({(path.names.length - 1).toLocaleString()} link{path.names.length === 2 ? "" : "s"}): <Arrows names={path.names} />{" "}
                      <button type="button" className="link-btn" onClick={() => { clearPath(); focusPathBox(); }}>Clear</button></p>
                  )}
                  {path && routes && routes.list.length > 1 && (
                    <div>
                      <p className="muted">{routes.more ? `${routes.list.length} of more than ${routes.list.length}` : routes.list.length} routes with {(routes.list[0].objects.length - 1).toLocaleString()} link{routes.list[0].objects.length === 2 ? "" : "s"}:</p>
                      <ol className="bloom-routes">
                        {routes.list.map((rt, i) => (
                          <li key={i}>
                            {/* Every route a button, the drawn one marked: choosing one keeps the focus where it is. */}
                            <button type="button" className="link-btn" aria-current={i === routes.at ? "true" : undefined}
                              onClick={() => { if (i !== routes.at) findPath(routes.from, routes.to, { allowBusy: routes.allowBusy, at: i }); }}>
                              {rt.objects.length > 2 ? <>via <Arrows names={rt.objects.slice(1, -1).map((o) => <>{o.displayName ?? o.name} <span className="muted">{typeName(o).toLowerCase()}</span>{repeatedNames(routes.list).has(o.displayName ?? o.name) && <StackTag instance={o.instance} />}</>)} /></> : "directly"}</button>
                            {i === routes.at && <span className="muted"> · drawn</span>}
                          </li>
                        ))}
                      </ol>
                    </div>
                  )}
                  {routes && routes.busy.length > 0 && !routes.allowBusy && (
                    <p className="muted">
                      Not gone through {routes.busy.length === 1 ? "a busy object" : `${routes.busy.length.toLocaleString()} busy objects`} (over {BUSY_LINKS.toLocaleString()} links each, such as{" "}
                      {routes.busy.slice(0, 2).map((e) => e.displayName ?? e.name).join(" and ")}): a path through {routes.busy.length === 1 ? "it" : "them"} says little.{" "}
                      <button type="button" className="link-btn" onClick={() => { findPath(routes.from, routes.to, { allowBusy: true }); focusPathBox(); }}>Go through busy objects</button>
                    </p>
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
              {sel.entity && <Neighbours model={model} catalog={catalog} id={sel.entity.id}
                onExpand={nodes.current.has(sel.entity.id) ? (kind, out) => { record(["k", sel.entity!.id, kind, out]); expand(sel.entity!.id, (nb) => nb.link.kind === kind && (nb.link.source === sel.entity!.id) === out); } : undefined}
                isShown={(ids) => ids.every((x) => drawnIds.has(x))} />}
              {sel.entity && <NodeProperties key={sel.entity.id} catalog={catalog} entity={sel.entity} />}
              {sel.bundle && <p className="small muted">The largest first: {sel.bundle.members.slice(0, 5).map((m) => m.displayName ?? m.name).join(", ")}{sel.bundle.members.length > 5 ? "…" : ""}</p>}
            </>
          ) : <p className="muted small">Select an object in the graph.</p>}
          <p className="small muted bloom-help">Double-click or <kbd>+</kbd> to expand, <kbd>−</kbd> to fold, <kbd>Delete</kbd> to hide (<em>Show hidden</em> brings them back), arrow keys to move to the next object that way, <kbd>Enter</kbd> to select it. Drag a node to pin it, drag the background to pan, scroll or pinch to zoom. Arrows: {arrowNow ?? "hover a link for the relationship"}.</p>
        </aside>
      </div>
    </div>
  );
}

/** A link's path from s to t, ending at t's edge: straight, through its middle (an arrow
 * there, busy), or curved (another link the other way between the same two). */
function linkPath(s: Node, t: Node, rt: number, curve: boolean, busy: boolean): string {
  const sx = s.x ?? 0, sy = s.y ?? 0, tx = t.x ?? 0, ty = t.y ?? 0;
  const dx = tx - sx, dy = ty - sy, d = Math.hypot(dx, dy) || 1;
  if (curve) {
    const off = Math.min(40, d * 0.18);
    const cx = (sx + tx) / 2 - (dy / d) * off, cy = (sy + ty) / 2 + (dx / d) * off;
    const ex = tx - cx, ey = ty - cy, el = Math.hypot(ex, ey) || 1;
    return `M${sx},${sy} Q${cx},${cy} ${tx - (ex / el) * rt},${ty - (ey / el) * rt}`;
  }
  const x2 = tx - (dx / d) * rt, y2 = ty - (dy / d) * rt;
  return busy ? `M${sx},${sy} L${(sx + x2) / 2},${(sy + y2) / 2} L${x2},${y2}` : `M${sx},${sy} L${x2},${y2}`;
}

/** Where a link's type is written: its middle, along it, never upside down. */
function linkLabelAt(s: Node, t: Node, curve: boolean): string {
  const sx = s.x ?? 0, sy = s.y ?? 0, tx = t.x ?? 0, ty = t.y ?? 0;
  const dx = tx - sx, dy = ty - sy, d = Math.hypot(dx, dy) || 1;
  let x = (sx + tx) / 2, y = (sy + ty) / 2;
  if (curve) { const off = Math.min(40, d * 0.18) / 2; x -= (dy / d) * off; y += (dx / d) * off; }
  let a = (Math.atan2(dy, dx) * 180) / Math.PI;
  if (a > 90) a -= 180; else if (a < -90) a += 180;
  return `translate(${x.toFixed(1)},${y.toFixed(1)}) rotate(${a.toFixed(1)})`;
}

/** How many hops along the data each object is from the start (Data flow layout): what
 * feeds it to the left, what reads it to the right; holding links count as one step on. */
function flowDepth(list: Node[], links: Edge[], start: string | undefined, model: GraphModel): Map<string, number> {
  const idOf = (x: unknown) => (typeof x === "string" ? x : (x as Node).id);
  const adj = new Map<string, { to: string; d: number }[]>();
  const add = (a: string, b: string, d: number) => { const l = adj.get(a); if (l) l.push({ to: b, d }); else adj.set(a, [{ to: b, d }]); };
  for (const e of links) {
    const a = idOf(e.source), b = idOf(e.target);
    // Stored a → b; the data goes b → a when the model reverses this kind.
    const step = model.reversed?.(e.kind) ? -1 : 1;
    add(a, b, step); add(b, a, -step);
  }
  const depth = new Map<string, number>();
  const roots = [...(start && list.some((n) => n.id === start) ? [start] : []), ...list.map((n) => n.id)];
  for (const root of roots) {
    if (depth.has(root)) continue;
    depth.set(root, 0);
    const queue = [root];
    while (queue.length) {
      const cur = queue.shift()!;
      for (const { to, d } of adj.get(cur) ?? []) if (!depth.has(to)) { depth.set(to, depth.get(cur)! + d); queue.push(to); }
    }
  }
  return depth;
}

/** The button pressed goes away: the focus goes back to the path box, not to the page. */
function focusPathBox() {
  requestAnimationFrame(() => document.querySelector<HTMLInputElement>(".bloom-path input[type=search]")?.focus());
}

/** Names that stand for more than one object in these routes (an admin role on two stacks):
 * those get their stack, so two routes do not read the same. */
function repeatedNames(list: Route[]): Set<string> {
  const ids = new Map<string, Set<string>>();
  for (const r of list) for (const o of r.objects) {
    const n = o.displayName ?? o.name;
    if (!ids.has(n)) ids.set(n, new Set());
    ids.get(n)!.add(o.id);
  }
  return new Set([...ids].filter(([, v]) => v.size > 1).map(([n]) => n));
}

/** Names with arrows between, read as "then". */
function Arrows({ names }: { names: ReactNode[] }) {
  return <>{names.map((n, i) => <Fragment key={i}>{i > 0 && <><span aria-hidden="true"> → </span><span className="visually-hidden"> then </span></>}{n}</Fragment>)}</>;
}
