import { StackTag } from "../components/StackTag";
import { StatTile, StatTiles } from "../components/StatTile";
import { NoMatches } from "../components/NoMatches";
import { onTabKeys } from "../lib/tabKeys";
import { useId, useMemo, useState } from "react";
import { useDataFlow } from "../lib/useDataFlow";
import { Link, Navigate } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import {
  COLLECT_LABEL, COLLECT_NOUN, USE_LABEL, flowSankey, overviewIndexes, trace,
  type CollectKind, type DataFlowModel, type FlowIndex, type PipelineRoute, type UseKind,
} from "../lib/dataFlow";
import { entityPath } from "../lib/routes";
import { Sparkline } from "../components/Sparkline";
import { SankeyChart } from "../components/SankeyChart";
import { ForwardingView } from "../components/ForwardingView";
import { BloomGraph } from "../components/BloomGraph";
import { FLOW_MODEL } from "../lib/flowGraph";
import { forwarding } from "../lib/forwarding";
import { ResponsiveDiagram } from "../components/ResponsiveDiagram";
import { flag, useUrlState, type ParamValue } from "../lib/urlState";
import { FilterBar } from "../components/FilterBar";
import { useNarrow } from "../components/NavParts";
import { EntityPicker } from "../components/EntityPicker";
import { plural, prop, typeLabel } from "../lib/labels";
import { oneOf } from "../lib/params";
import { useRoving } from "../lib/roving";
import "./DataFlowPage.css";
import { cutAtWord } from "../lib/cutText";

const VIEWS = [
  ["indexes", "Indexes"],
  ["flow", "Flows"],
  ["graph", "Graph"],
  ["forwarding", "Forwarding tiers"],
  ["routing", "Routing"],
  ["trace", "Trace"],
] as const;
type View = (typeof VIEWS)[number][0];
const VIEW_IDS = VIEWS.map(([id]) => id);
const nameOnly = (e: Entity) => e.name;

const compactFmt = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
/** Events are whole: an average under a thousand is rounded (857, not 857.4); larger ones are
 * compact (1.2K, 3.4M). */
const compact = { format: (n: number) => compactFmt.format(Math.abs(n) < 1000 ? Math.round(n) : n) };
// Whole events: an average of 875.1 a day reads 875, and under one a day says so.
// The average of the last seven days (empty days count), as Data size and the index page give it.
/** Forwarders, saying how many are Splunk Stream's (the forwarding tiers show splunkd's only). */
const fwdText = (m: DataFlowModel) => `${plural(m.forwarderMachines, "forwarder")}${m.streamForwarders ? ` (${m.streamForwarders} Stream)` : ""}`;
const perDay = (n: number) => (n <= 0 ? "none" : n < 1 ? "under 1/day on average" : `${compact.format(n < 1000 ? Math.round(n) : n)}/day on average`);
/** What an overview says about pipelines: where they send, which filter, which are not running. */
const pipeText = (ps: PipelineRoute[]) => {
  const toIdx = ps.filter((p) => p.toIndexes.length).length, filters = ps.filter((p) => p.filters).length;
  const off = ps.filter((p) => p.published === false).length;
  return [toIdx && `${toIdx} to index`, filters && `${filters} filter events`, off && `${off} not published`].filter(Boolean).join(" · ") || "before indexing";
};
const pipeTitle = (ps: PipelineRoute[]) => {
  const kinds = new Set(ps.map((p) => p.processor));
  const only = kinds.size === 1 ? [...kinds][0] : undefined;
  return only && only !== "Pipeline" ? plural(ps.length, `${only} pipeline`) : plural(ps.length, "processor pipeline");
};
// Cut between words: a box's visible text is the start of its accessible name (speech input).
const short = cutAtWord;
/** Names that occur more than once in a list (the same name on two stacks). */
const repeated = (names: string[]) => { const seen = new Set<string>(), twice = new Set<string>(); for (const n of names) (seen.has(n) ? twice : seen).add(n); return twice; };

const PROBLEM_LABEL = { unread: "nobody reads it", empty: "read, no data", unhealthy: "health check", hecMismatch: "HEC count far above index count" } as const;
type ProblemKind = keyof typeof PROBLEM_LABEL;
/** The index list's problem filter: "1" any problem, a kind (the overview's chips) only that
 * one, anything else none. */
const problemParam = (p: string | null): ProblemKind | "any" | undefined =>
  p === "1" ? "any" : p && p in PROBLEM_LABEL ? (p as ProblemKind) : undefined;
const USE_KINDS = Object.keys(USE_LABEL) as UseKind[];

/** Data flow: collected, routed, stored, used. */
export function DataFlowPage() {
  const { catalog } = useCatalog();
  const [params, set] = useUrlState();
  const model = useDataFlow(catalog);
  const fwd = useMemo(() => forwarding(catalog), [catalog]);
  const overview = useMemo(() => (model ? overviewIndexes(model) : undefined), [model]);
  // An unknown view (an old or mistyped link) shows the default one.
  const view: View = oneOf(params.get("view"), VIEW_IDS, "indexes");
  const narrow = useNarrow();
  if (params.get("view") === "size") return <Navigate to="/datasize" replace />;
  if (!model || !overview) {
    return (
      <div className="dataflow-page">
        <h1>Data flow</h1>
        <p className="muted" role="status">Working out how data flows through {catalog.ofType("index").length.toLocaleString()} indexes…</p>
      </div>
    );
  }
  if (!model.indexes.length && !fwd.hops.length) {
    return (
      <div className="dataflow-page">
        <h1>Data flow</h1>
        <p className="muted">No indexes in this catalog.</p>
      </div>
    );
  }
  // Counted as the index list shows them by default: without internal indexes.
  const { own, unread, empty } = overview;
  const total = own.reduce((t, i) => t + i.perDay, 0);
  const summary = (
    <>
      <p className="lede">How data comes in (inputs, HTTP Event Collector, DB Connect, Stream, searches writing results), where it is routed, the indexes it lands in, and what reads it. Volumes are the last week&apos;s average events a day the build counted; a sourcetype&apos;s share of an index is from its own count there.</p>
      <StatTiles label="Data flow totals">
        <StatTile value={own.length.toLocaleString()} label={own.length === 1 ? "index" : "indexes"} note="internal ones left out" to="?view=indexes" />
        <StatTile value={compact.format(total)} label="events a day" note="last week's average" />
        <StatTile value={model.hosts.toLocaleString()} label={model.hosts === 1 ? "host" : "hosts"} note={model.forwarderMachines ? fwdText(model) : undefined} />
        <StatTile value={model.outputs.length.toLocaleString()} label={model.outputs.length === 1 ? "output group" : "output groups"} note={model.routing.length ? plural(model.routing.length, "routing transform") : undefined} />
      </StatTiles>
      <div className="chips topo-summary">
        {fwd.hops.length > 0 && <button type="button" className="chip" onClick={() => set({ view: "forwarding" })}>{fwd.tiers ? plural(fwd.tiers, "forwarding tier") : "no intermediate forwarders"}</button>}
        {unread.length > 0 && <button type="button" className="chip chip-warn" onClick={() => set({ view: "indexes", problems: "unread", reader: null, q: null, internal: null })}>{plural(unread.length, "index", "indexes")} nobody reads</button>}
        {empty.length > 0 && <button type="button" className="chip chip-warn" onClick={() => set({ view: "indexes", problems: "empty", reader: null, q: null, internal: null })}>{plural(empty.length, "index", "indexes")} read but empty</button>}
      </div>
    </>
  );
  return (
    <div className="dataflow-page">
      <h1>Data flow</h1>
      {/* On phones the summary folds away with the overview, so the chosen view starts on the first screen. */}
      {!narrow && summary}
      {narrow ? (
        // On phones the chosen view comes first (R-47): the overview folds away.
        <details className="dataflow-overview">
          <summary className="btn btn-small">Totals and overview: collected, routed, stored, used</summary>
          {summary}
          <Pipeline model={model} tiers={fwd.hops.length ? fwd.tiers : undefined} intermediates={fwd.intermediates.length} go={(v, extra) => set({ view: v, ...extra })} />
        </details>
      ) : (
        <Pipeline model={model} tiers={fwd.hops.length ? fwd.tiers : undefined} intermediates={fwd.intermediates.length} go={(v, extra) => set({ view: v, ...extra })} />
      )}
      <div className="tabs topo-tabs" role="tablist" aria-label="Views" onKeyDown={onTabKeys}>
        {VIEWS.map(([id, label]) => (
          <button key={id} id={`dataflow-tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls="dataflow-panel" tabIndex={view === id ? 0 : -1} className={view === id ? "tab active" : "tab"} onClick={() => set({ view: id })}>{label}</button>
        ))}
      </div>
      <div id="dataflow-panel" role="tabpanel" aria-labelledby={`dataflow-tab-${view}`}>
      {view === "indexes" && <IndexTable model={model} q={params.get("q") ?? ""} setQ={(v) => set({ q: v })} internal={flag(params, "internal")} setInternal={(on) => set({ internal: on })}
        problem={problemParam(params.get("problems"))} setOnlyProblems={(on) => set({ problems: on })}
        reader={USE_KINDS.find((k) => k === params.get("reader"))} clearReader={() => set({ reader: null })}
        clearAll={() => set({ q: null, problems: null, internal: null, reader: null })} open={(id) => set({ view: "trace", sel: id })} />}
      {view === "flow" && <FlowTab model={model} />}
      {view === "graph" && <>
        <p className="small muted">How much goes where reads better as widths: <button type="button" className="link-btn" onClick={() => set({ view: "flow" })}>see the volumes as a Sankey</button>.</p>
        <BloomGraph model={FLOW_MODEL} catalog={catalog} headingLevel={2} start={params.get("start") ?? undefined} setStart={(id) => set({ start: id })} />
      </>}
      {view === "forwarding" && <ForwardingView f={fwd} />}
      {view === "routing" && <RoutingTab model={model} />}
      {view === "trace" && <TraceTab model={model} sel={params.get("sel") ?? undefined} setSel={(id) => set({ sel: id })} />}
      </div>
    </div>
  );
}

// --- Overview ---------------------------------------------------------------------------------

/** Four stages left to right: collected, routed, stored, used; widths of nothing, counts and
 * volumes in the boxes. */
function Pipeline({ model, tiers, intermediates, go }: { model: DataFlowModel; tiers?: number; intermediates: number; go: (view: string, extra?: Record<string, ParamValue>) => void }) {
  // Each box is named by what it shows (its counts and volume), the action it takes is its
  // description; the diagram is one Tab stop, arrow keys move between the boxes.
  const hintId = useId();
  const HINTS = ["show the flows", "open forwarding", "open routing", "open the list", "see the indexes read"] as const;
  const act = (id: string, view: string, name: string, hint: (typeof HINTS)[number], extra?: Record<string, ParamValue>) => ({
    className: "topo-diagram-node", role: "button", ...roving.node(id), "aria-label": name, "aria-describedby": `${hintId}-${HINTS.indexOf(hint)}`,
    onClick: () => go(view, extra), onKeyDown: (e: React.KeyboardEvent) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(view, extra); }
      else roving.keyDown(e, id, points);
    },
  });
  // A Used box lists the indexes that kind of reader reads, counted as the box counts them
  // (internal ones left out); the Stored box opens the whole list.
  const readBy = (k: UseKind) => ({ reader: k, problems: null, q: null, internal: null });
  const allIndexes = { reader: null, problems: null };
  const collect = new Map<CollectKind, { n: Set<string>; perDay: number }>();
  const use = new Map<UseKind, { n: Set<string>; indexes: number }>();
  const own = model.indexes.filter((i) => !i.internal && !i.copyOf);
  for (const i of own) {
    for (const [k, es] of i.collectors) { const c = collect.get(k) ?? { n: new Set(), perDay: 0 }; es.forEach((e) => c.n.add(`${e.type}|${e.name}`)); collect.set(k, c); } // by name: a token on two stacks is one token
    let byType = 0;
    for (const s of i.sourcetypes) { const c = collect.get(s.collect) ?? { n: new Set(), perDay: 0 }; c.perDay += s.perDay; byType += s.perDay; collect.set(s.collect, c); }
    // Events the index counts that no sourcetype accounts for (none measured by sourcetype):
    // not known how they came in, so Collected adds up to Stored.
    if (i.perDay - byType > 0.5) { const c = collect.get("unknown") ?? { n: new Set(), perDay: 0 }; c.perDay += i.perDay - byType; collect.set("unknown", c); }
    for (const [k, es] of i.readers) { const u = use.get(k) ?? { n: new Set(), indexes: 0 }; es.forEach((e) => u.n.add(e.id)); u.indexes++; use.set(k, u); }
  }
  const collectRows = [...collect.entries()].sort((a, b) => b[1].perDay - a[1].perDay || b[1].n.size - a[1].n.size);
  const useRows = [...use.entries()].sort((a, b) => b[1].n.size - a[1].n.size);
  const unread = model.indexes.filter((i) => !i.copyOf && i.problems.includes("unread"));
  const drops = model.routing.filter((r) => r.drops).length;
  const toIdx = model.routing.filter((r) => r.toIndexes.length).length;
  const toOut = model.routing.filter((r) => r.toOutputs.length).length;
  const servers = new Set(model.outputs.flatMap((o) => prop<string[]>(o, "servers") ?? []));
  const colX = [10, 290, 570, 850], boxW = 240, rowH = 46, gap = 8;
  const rows = Math.max(collectRows.length, useRows.length, 3 + Math.min(6, own.length) / 2);
  const H = 30 + rows * (rowH + gap);
  // The Stored box lists as many indexes as its height holds (no empty space under a few),
  // and is only as tall as what it lists, centred on the arrows.
  const fits = Math.max(1, Math.floor((H - 30 - gap - 84) / 18));
  const top = own.slice(0, own.length > fits ? fits - 1 : fits);
  const more = own.length - top.length;
  const topRepeats = repeated(top.map((i) => i.index.name));
  const storeH = Math.min(H - 30 - gap, 84 + (top.length + (more ? 1 : 0)) * 18);
  const storeY = 30 + (H - 30 - gap - storeH) / 2;
  const routeBoxes = [
    { view: "forwarding", title: `${plural(model.hosts, "host")}${model.forwarderMachines ? ` · ${fwdText(model)}` : ""}`, sub: tiers === undefined ? "send data in" : tiers ? `through ${plural(tiers, "forwarding tier")} (${plural(intermediates, "intermediate")})` : "straight to the indexers" },
    { view: "routing", title: `${plural(model.outputs.length, "output group")}`, sub: servers.size ? `to ${plural(servers.size, "receiver")}` : "no receivers known" },
    { view: "routing", title: `${plural(model.routing.length, "routing transform")}`, sub: [toIdx && `${toIdx} to index`, toOut && `${toOut} to outputs`, drops && `${drops} drop`].filter(Boolean).join(" · ") || "none" },
    // Ingest Processor pipelines (imported on the Build page) process events before indexing.
    ...(model.pipelines.length ? [{ view: "routing", title: pipeTitle(model.pipelines), sub: pipeText(model.pipelines) }] : []),
  ];
  const mid = (i: number) => 30 + i * (rowH + gap) + rowH / 2;
  const routeY = (i: number) => H / 2 - (routeBoxes.length * (rowH + gap)) / 2 + i * (rowH + gap);
  // Box centres, in reading order (column by column), for the arrow keys.
  const points = [
    ...collectRows.map(([k], i) => ({ id: `c:${k}`, x: colX[0] + boxW / 2, y: mid(i) })),
    ...routeBoxes.map((_, i) => ({ id: `r:${i}`, x: colX[1] + boxW / 2, y: routeY(i) + rowH / 2 })),
    { id: "s", x: colX[2] + boxW / 2, y: storeY + storeH / 2 },
    ...useRows.map(([k], i) => ({ id: `u:${k}`, x: colX[3] + boxW / 2, y: mid(i) })),
  ];
  const roving = useRoving(points.map((p) => p.id));
  // The stored box is named by every line it shows, in order (speech input says what it sees).
  const storeSub = short(`${perDay(own.reduce((t, i) => t + i.perDay, 0))} · not internal`, 40);
  const storeLines = top.map((i) => short(`${topRepeats.has(i.index.name) ? `${i.index.name} (${i.index.instance})` : i.index.name} · ${perDay(i.perDay).replace(" on average", "")}`, 36));
  const storeName = [`${plural(own.length, "index", "indexes")}: ${storeSub}`, ...(unread.length ? [`${unread.length} nobody reads`] : []), ...storeLines, ...(more > 0 ? [`and ${plural(more, "more index", "more indexes")}`] : [])].join(". ");
  // Connector width carries the amount (R-58): daily volume in, objects using out.
  const maxIn = Math.max(0, ...collectRows.map(([, c]) => c.perDay));
  const maxUse = Math.max(0, ...useRows.map(([, u]) => u.n.size));
  const width = (v: number, max: number) => (max > 0 ? 1 + 9 * (v / max) : 1.5);
  const item = (view: string, what: string, title: string, sub: string, extra?: Record<string, ParamValue>) => (
    // Named by what it shows; what it does follows as hidden text (an aria-label hid the counts).
    <li key={`${view}:${title}`}><button type="button" className="btn btn-small" onClick={() => go(view, extra)}><strong>{title}</strong> <span className="muted">{sub}</span><span className="visually-hidden">: {what.slice(what.lastIndexOf(": ") + 2)}</span></button></li>
  );
  const list = (
    <ol className="dataflow-list" aria-label="Data flow: collected, routed, stored, used">
      <li><h2>Collected</h2><ul>{collectRows.map(([k, c]) => item("flow", `${COLLECT_LABEL[k]}: show the flows`, COLLECT_LABEL[k], `${c.n.size ? plural(c.n.size, ...COLLECT_NOUN[k]) + " · " : ""}${perDay(c.perDay)}`))}</ul></li>
      <li><h2>Forwarded and routed</h2><ul>{routeBoxes.map((b) => item(b.view, `${b.title}: open ${b.view}`, b.title, b.sub))}</ul></li>
      <li><h2>Stored</h2><ul>{item("indexes", "Indexes: open the list", plural(own.length, "index", "indexes"), `${perDay(own.reduce((t, i) => t + i.perDay, 0))}${unread.length ? ` · ${unread.length} nobody reads` : ""}`, allIndexes)}</ul></li>
      <li><h2>Used</h2><ul>{useRows.map(([k, u]) => item("indexes", `${USE_LABEL[k]}: see the indexes read`, USE_LABEL[k], `${u.n.size.toLocaleString()} · read ${plural(u.indexes, "index", "indexes")}`, readBy(k)))}</ul></li>
    </ol>
  );
  return (
    <>
    <ResponsiveDiagram width={1100} fallback={list} maxScale={1.35}>
    <svg className="topo-diagram dataflow-pipeline" viewBox={`0 0 1100 ${H}`} role="group" aria-label="Data flow: collected, routed, stored, used">
      <desc>{`Collected by ${collectRows.map(([k]) => COLLECT_LABEL[k]).join(", ")}; stored in ${plural(own.length, "index", "indexes")} (internal ones left out); read by ${useRows.map(([k]) => USE_LABEL[k]).join(", ") || "nothing"}.`}</desc>
      {["Collected", "Forwarded and routed", "Stored", "Used"].map((t, i) => <text key={t} x={colX[i]} y={18} className="topo-diagram-tier">{t}</text>)}
      <defs><marker id="df-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" className="topo-diagram-arrowhead" /></marker></defs>
      {collectRows.map(([, c], i) => <path key={`c${i}`} d={`M${colX[0] + boxW},${mid(i)} C${colX[0] + boxW + 20},${mid(i)} ${colX[1] - 20},${H / 2} ${colX[1] - 6},${H / 2}`} className="topo-diagram-arrow dataflow-thin" style={{ strokeWidth: width(c.perDay, maxIn) }} />)}
      <path d={`M${colX[1] + boxW},${H / 2} L${colX[2] - 6},${H / 2}`} className="topo-diagram-arrow" markerEnd="url(#df-arrow)" />
      {useRows.map(([, u], i) => <path key={`u${i}`} d={`M${colX[2] + boxW},${H / 2} C${colX[2] + boxW + 20},${H / 2} ${colX[3] - 20},${mid(i)} ${colX[3] - 6},${mid(i)}`} className="topo-diagram-arrow dataflow-thin" style={{ strokeWidth: width(u.n.size, maxUse) }} />)}
      {collectRows.map(([k, c], i) => (
        <g key={k} {...act(`c:${k}`, "flow", `${COLLECT_LABEL[k]}: ${c.n.size ? plural(c.n.size, ...COLLECT_NOUN[k]) + " · " : ""}${perDay(c.perDay)}`, "show the flows")} transform={`translate(${colX[0]},${30 + i * (rowH + gap)})`}>
          <rect width={boxW} height={rowH} rx={6} className={k === "unknown" ? "warn" : ""} />
          {/* The trailing spaces keep the lines apart as words in the box's text. */}
          <text x={10} y={19} className="topo-diagram-name small">{COLLECT_LABEL[k]}{" "}</text>
          <text x={10} y={37} className="topo-diagram-sub">{c.n.size ? plural(c.n.size, ...COLLECT_NOUN[k]) + " · " : ""}{perDay(c.perDay)}</text>
        </g>
      ))}
      {routeBoxes.map((b, i) => (
        <g key={i} {...act(`r:${i}`, b.view, `${b.title}: ${short(b.sub, 40)}${b.sub.length > 40 ? `. In full: ${b.sub}` : ""}`, b.view === "forwarding" ? "open forwarding" : "open routing")} transform={`translate(${colX[1]},${routeY(i)})`}>
          <rect width={boxW} height={rowH} rx={6} />
          <text x={10} y={19} className="topo-diagram-name small">{b.title}{" "}</text>
          <text x={10} y={37} className="topo-diagram-sub">{short(b.sub, 40)}{b.sub.length > 40 && <title>{b.sub}</title>}</text>
        </g>
      ))}
      <g {...act("s", "indexes", storeName, "open the list", allIndexes)} transform={`translate(${colX[2]},${storeY})`}>
        <rect width={boxW} height={storeH} rx={8} className={unread.length ? "warn" : ""} />
        <text x={10} y={22} className="topo-diagram-name">{plural(own.length, "index", "indexes")}{" "}</text>
        <text x={10} y={42} className="topo-diagram-sub">{storeSub}{" "}<title>Events a day into the indexes, internal ones (_internal, _audit...) left out</title></text>
        {unread.length > 0 && <text x={10} y={60} className="topo-diagram-sub"><tspan className="warn-text">{unread.length} nobody reads</tspan>{" "}</text>}
        {top.map((i, n) => {
          // The whole line is cut to fit the box. The subtitle already says these are averages,
          // and a name listed twice (one per stack) says which stack.
          const line = `${topRepeats.has(i.index.name) ? `${i.index.name} (${i.index.instance})` : i.index.name} · ${perDay(i.perDay).replace(" on average", "")}`;
          return <text key={i.index.id} x={10} y={84 + n * 18} className="topo-diagram-sub">{short(line, 36)}{" "}{line.length > 36 && <title>{line}</title>}</text>;
        })}
        {more > 0 && <text x={10} y={84 + top.length * 18} className="topo-diagram-sub">and {plural(more, "more index", "more indexes")}</text>}
      </g>
      {useRows.map(([k, u], i) => (
        <g key={k} {...act(`u:${k}`, "indexes", `${USE_LABEL[k]}: ${u.n.size.toLocaleString()} · read ${plural(u.indexes, "index", "indexes")}`, "see the indexes read", readBy(k))} transform={`translate(${colX[3]},${30 + i * (rowH + gap)})`}>
          <rect width={boxW} height={rowH} rx={6} />
          <text x={10} y={19} className="topo-diagram-name small">{USE_LABEL[k]}{" "}</text>
          <text x={10} y={37} className="topo-diagram-sub">{u.n.size.toLocaleString()} · read {plural(u.indexes, "index", "indexes")}</text>
        </g>
      ))}
    </svg>
    </ResponsiveDiagram>
    <p className="small muted dataflow-key">Line width: the daily volume each way of collecting sends in, and how many objects of each kind read the data.</p>
    <div hidden>{HINTS.map((h, i) => <span key={h} id={`${hintId}-${i}`}>{h[0].toUpperCase() + h.slice(1)}</span>)}</div>
    </>
  );
}

// --- Indexes ------------------------------------------------------------------------------------

const ROWS = 300;

function IndexTable({ model, q, setQ, internal, setInternal, problem, setOnlyProblems, reader, clearReader, clearAll, open }: {
  model: DataFlowModel; q: string; setQ: (q: string) => void; internal: boolean; setInternal: (on: boolean) => void;
  problem?: ProblemKind | "any"; setOnlyProblems: (on: boolean) => void; reader?: UseKind; clearReader: () => void; clearAll: () => void; open: (id: string) => void;
}) {
  const needle = q.trim().toLowerCase();
  const rows = model.indexes.filter((i) => !i.copyOf &&
    (internal || !i.internal) && (!problem || (problem === "any" ? i.problems.length : i.problems.includes(problem))) &&
    (!reader || i.readers.has(reader)) &&
    (!needle || i.index.name.toLowerCase().includes(needle) || i.sourcetypes.some((s) => s.st.name.toLowerCase().includes(needle))));
  return (
    <div>
      <FilterBar
        label="Filter indexes"
        count={{ shown: rows.length, total: model.indexes.filter((i) => !i.copyOf && (internal || !i.internal)).length, noun: "index", nouns: "indexes" }}
        chips={[
          ...(problem ? [{ key: "problems", label: "Only", value: problem === "any" ? "with problems" : PROBLEM_LABEL[problem], onRemove: () => setOnlyProblems(false) }] : []),
          ...(reader ? [{ key: "reader", label: "Read by", value: USE_LABEL[reader], onRemove: clearReader }] : []),
          ...(internal ? [{ key: "internal", label: "Including", value: "internal indexes", onRemove: () => setInternal(false) }] : []),
        ]}
        onClearAll={clearAll}
        fields={[{ kind: "search", key: "q", label: "Index or sourcetype", value: q, placeholder: "name contains…", onChange: setQ }]}
        extra={<>
          <label className="sort fb-check"><input type="checkbox" checked={!!problem} onChange={(e) => setOnlyProblems(e.target.checked)} /> Only problems</label>
          <label className="sort fb-check"><input type="checkbox" checked={internal} onChange={(e) => setInternal(e.target.checked)} /> Internal indexes</label>
        </>}
      />
      <div className="table-wrap table-scrolls topo-matrix-wrap">
        <table className="mini-table dataflow-table"><caption className="visually-hidden">Indexes</caption>
          <thead><tr><th>Index</th><th>Events a day</th><th>Sourcetypes</th><th className="num">Hosts</th><th>Collected by</th><th>Read by</th><th>Retention</th></tr></thead>
          <tbody>
            {rows.slice(0, ROWS).map((i) => <IndexRow key={i.index.id} i={i} open={open} />)}
            {!rows.length && <tr className="empty-row"><td colSpan={7}><NoMatches noun="index" onClear={clearAll} /></td></tr>}
          </tbody>
        </table>
      </div>
      {rows.length > ROWS && <p className="small muted">The first {ROWS} shown, by volume; filter to narrow.</p>}
    </div>
  );
}

function IndexRow({ i, open }: { i: FlowIndex; open: (id: string) => void }) {
  const ret = prop<number>(i.index, "retentionDays");
  return (
    <tr className={i.problems.length ? "dataflow-problem" : ""}>
      <th scope="row">
        <button type="button" className="link-btn" onClick={() => open(i.index.id)} title="Trace what feeds it and what reads it">{i.index.name}</button><StackTag instance={i.index.instance} />{i.copies?.map((c) => <StackTag key={c.id} instance={c.instance} />)}
        {i.copies?.length ? <div className="small muted">one index on a shared cluster</div> : null}
        {i.problems.map((p) => <div key={p} className="small status-label status-warning">{PROBLEM_LABEL[p]}</div>)}
      </th>
      <td>{i.series ? <Sparkline series={i.series} width={110} height={24} label={`Daily events for ${i.index.name}`} valueNote="last day" /> : null}<div className="small dataflow-perday">{perDay(i.perDay)}{i.hecPerDay !== undefined && <div className="muted" title="What the HTTP Event Collector tokens whose default index this is say they indexed a day (30-day average). Events can name another index, so this is not added to the index's count.">HEC tokens report {perDay(i.hecPerDay)}</div>}</div></td>
      <td className="small">{i.sourcetypes.slice(0, 3).map((s) => <div key={s.st.id}><Link to={entityPath(s.st.id)}>{short(s.st.name, 28)}</Link> <span className="muted">{compact.format(s.perDay)}</span></div>)}{i.sourcetypes.length > 3 && <span className="muted">and {i.sourcetypes.length - 3} more</span>}</td>
      <td className="num">{i.hosts ? i.hosts.toLocaleString() : ""}</td>
      <td className="small">{[...i.collectors.entries()].map(([k, es]) => <div key={k}>{COLLECT_LABEL[k]} <span className="muted">{es.length}</span></div>)}{i.routedBy.length > 0 && <div>Routed here by {plural(i.routedBy.length, "transform")}</div>}</td>
      <td className="small">{[...i.readers.entries()].map(([k, es]) => <div key={k}>{USE_LABEL[k]} <span className="muted">{es.length}</span></div>)}{!i.readers.size && <span className="muted">Nothing</span>}</td>
      <td className="small">{ret ? `${Math.round(ret).toLocaleString()} days` : ""}</td>
    </tr>
  );
}

// --- Flows --------------------------------------------------------------------------------------

function FlowTab({ model }: { model: DataFlowModel }) {
  // Hundreds of sourcetypes are mostly Other: start without them then.
  const [sts, setSts] = useState(() => new Set(model.indexes.flatMap((i) => i.sourcetypes.map((s) => s.st.id))).size <= 60);
  const [internal, setInternal] = useState(false);
  const flow = useMemo(() => flowSankey(model.indexes.filter((i) => !i.copyOf && (internal || !i.internal)), sts), [model, sts, internal]);
  return (
    <div>
      <div className="topo-toolbar">
        <label><input type="checkbox" checked={sts} onChange={(e) => setSts(e.target.checked)} /> Sourcetypes</label>
        <label><input type="checkbox" checked={internal} onChange={(e) => setInternal(e.target.checked)} /> Internal indexes</label>
        <span className="muted small">Widths: events a day. One scale throughout, so widths compare across columns. The last column is an estimate (grey): an index&apos;s volume is split evenly between the kinds of thing that read it; what nobody reads ends in Not read. The smallest are grouped as Other.</span>
      </div>
      <SankeyChart flow={flow} unit="events a day" format={(n) => compact.format(n)} estimatedFrom={flow.columns.length - 1} />
    </div>
  );
}

// --- Routing ------------------------------------------------------------------------------------

function RoutingTab({ model }: { model: DataFlowModel }) {
  const { catalog } = useCatalog();
  return (
    <div className="dataflow-routing">
      <h2>Routing transforms</h2>
      {model.routing.length ? (
        <div className="table-wrap">
          <table className="mini-table"><caption className="visually-hidden">Routing transforms</caption>
            <thead><tr><th>Transform</th><th>Applies to</th><th>Sends events to</th></tr></thead>
            <tbody>{model.routing.map((r) => (
              <tr key={r.transform.id}>
                <td><Link to={entityPath(r.transform.id)}>{r.transform.name}</Link><StackTag instance={r.transform.instance} /></td>
                <td className="small">{r.sourcetypes.map((s) => <div key={s.id}><Link to={entityPath(s.id)}>{s.name}</Link></div>)}{!r.sourcetypes.length && <span className="muted">Not known</span>}</td>
                <td className="small">
                  {r.drops && <span className="status-label status-warning">dropped (null queue)</span>}
                  {r.toIndexes.map((x) => <div key={x.id}>index <Link to={entityPath(x.id)}>{x.name}</Link></div>)}
                  {r.toOutputs.map((x) => <div key={x.id}>output group <Link to={entityPath(x.id)}>{x.displayName ?? x.name}</Link></div>)}
                </td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      ) : <p className="muted small">No transform changes the index, the output group or drops events.</p>}
      {model.pipelines.length > 0 && <>
        <h2>Edge and Ingest Processor pipelines</h2>
        <p className="muted small">
          From the build&apos;s Data Management part or imported on the Build page. Each processes the events its source rules match before they are indexed.
          Where it sends is the index its SPL2 sets, else the indexes of what it reads (an estimate).
        </p>
        <div className="table-wrap">
          <table className="mini-table"><caption className="visually-hidden">Edge and Ingest Processor pipelines</caption>
            <thead><tr><th>Pipeline</th><th>Reads</th><th>Sends events to</th><th>State</th></tr></thead>
            <tbody>{model.pipelines.map((p) => (
              <tr key={p.pipeline.id}>
                <td><Link to={entityPath(p.pipeline.id)}>{p.pipeline.displayName ?? p.pipeline.name}</Link><StackTag instance={p.pipeline.instance} /><div className="muted small">{p.processor}</div></td>
                <td className="small">
                  {p.reads.slice(0, 5).map((x) => <div key={x.id}>{x.type} <Link to={entityPath(x.id)}>{x.name}</Link></div>)}
                  {p.reads.length > 5 && <span className="muted">and {(p.reads.length - 5).toLocaleString()} more</span>}
                  {!p.reads.length && <span className="muted">Nothing in the catalog matches its source rules</span>}
                </td>
                <td className="small">
                  {p.filters && <div><span className="status-label status-warning">filters: drops events it does not keep</span></div>}
                  {p.toIndexes.map((x) => <div key={x.id}>index <Link to={entityPath(x.id)}>{x.name}</Link></div>)}
                  {p.destination && <div className="muted">destination {p.destination}</div>}
                  {!p.toIndexes.length && !p.destination && <span className="muted">Not known</span>}
                </td>
                <td className="small">{p.published === undefined ? <span className="muted">not known</span> : p.published ? "published" : <span className="status-label status-warning">not published</span>}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </>}
      <h2>Output groups</h2>
      {model.outputs.length ? (
        <div className="table-wrap">
          <table className="mini-table"><caption className="visually-hidden">Output groups</caption>
            <thead><tr><th>Output group</th><th>Receivers</th><th>Settings</th><th className="num" title="Inputs that name this group (_TCP_ROUTING). Inputs that name none go to the default group.">Inputs naming it</th></tr></thead>
            <tbody>{model.outputs.map((o) => {
              let fed = 0;
              catalog.eachEdgeOfType(o.id, false, "feeds", () => { fed++; });
              return (
                <tr key={o.id}>
                  <td><Link to={entityPath(o.id)}>{o.displayName ?? o.name}</Link><div className="muted small">{o.instance}</div></td>
                  <td className="small">{(prop<string[]>(o, "servers") ?? []).join(", ") || prop<string>(o, "uri") || (prop<string>(o, "indexerDiscovery") ? `indexer discovery ${prop<string>(o, "indexerDiscovery")}` : "—")}</td>
                  <td className="small">{[prop<boolean>(o, "default") && "default", prop<boolean>(o, "ssl") && "TLS", prop<boolean>(o, "useAck") && "acknowledged", prop<string>(o, "kind")].filter(Boolean).join(" · ")}</td>
                  <td className="num">{fed ? fed.toLocaleString() : <span className="muted" title={prop<boolean>(o, "default") ? "None names it: as the default group it takes every input that names no group." : "None names it."}>{prop<boolean>(o, "default") ? "default" : "0"}</span>}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      ) : <p className="muted small">No output groups read (outputs.conf of this instance or of deployment apps).</p>}
    </div>
  );
}

// --- Trace --------------------------------------------------------------------------------------

function TraceTab({ model, sel, setSel }: { model: DataFlowModel; sel?: string; setSel: (id: string | undefined) => void }) {
  const { catalog } = useCatalog();
  const chosen = sel ? catalog.byId.get(sel) : undefined;
  const pool = useMemo(() => [...catalog.ofType("index"), ...catalog.ofType("sourcetype"), ...catalog.ofType("host")], [catalog]);
  const t = useMemo(() => (chosen ? trace(catalog, model, chosen) : undefined), [catalog, model, chosen]);
  const col = (title: string, groups: { label: string; items: Entity[] }[]) => (
    <div>
      <h3>{title}</h3>
      {groups.map((g) => {
        // A name listed twice (a dashboard on two stacks) says which stack each is on.
        const shown = g.items.slice(0, 15), twice = repeated(shown.map((x) => x.displayName ?? x.name));
        return (
          <div key={g.label} className="dataflow-trace-group">
            <strong className="small">{g.label} <span className="muted">({g.items.length})</span></strong>
            <ul>{shown.map((x) => <li key={x.id}><Link to={entityPath(x.id)}>{short(x.displayName ?? x.name, 44)}</Link>{twice.has(x.displayName ?? x.name) && <StackTag instance={x.instance} />}</li>)}</ul>
            {g.items.length > 15 && <p className="small muted">and {g.items.length - 15} more</p>}
          </div>
        );
      })}
      {!groups.length && <p className="muted small">Nothing known</p>}
    </div>
  );
  const ix = chosen?.type === "index" ? model.indexes.find((i) => i.index.id === chosen.id) : undefined;
  return (
    <div>
      <div className="topo-toolbar">
        <EntityPicker pool={pool} chosen={chosen} onChoose={setSel} nameOf={nameOnly}
          detail={(e) => (catalog.bundle.instances.length > 1 ? `${typeLabel(e.type)} · ${catalog.bundle.instances.find((i) => i.id === e.instance)?.name ?? e.instance}` : typeLabel(e.type))}
          placeholder="Find an index, sourcetype or host" label="Find an index, sourcetype or host" noMatch="No index, sourcetype or host has that in its name." />
      </div>
      {chosen && t && (
        <div className="dataflow-trace">
          {col("Comes from", t.upstream)}
          <div className="dataflow-trace-center">
            <span className="type-badge">{typeLabel(chosen.type)}</span>
            <h3><Link to={entityPath(chosen.id)}>{chosen.name}</Link><StackTag instance={chosen.instance} /></h3>
            {ix && <p className="small">{perDay(ix.perDay)}{ix.problems.map((p) => <span key={p} className="status-label status-warning"> {PROBLEM_LABEL[p]}</span>)}</p>}
            {ix?.series && <Sparkline series={ix.series} width={180} label={`Daily events for ${chosen.name}`} />}
          </div>
          {col("Goes to and is read by", t.downstream)}
        </div>
      )}
      {!chosen && <p className="muted small">Type at least two letters of an index, sourcetype or host.</p>}
    </div>
  );
}
