/** Forwarding tiers: a diagram of the hops from forwarders to where data is indexed, the
 * routes forwarders take, and the intermediate forwarders. */
import { Link } from "react-router-dom";
import { describeRoute, KIND_LABEL, type Forwarding, type FwdNode } from "../lib/forwarding";
import { entityPath } from "../lib/routes";
import { plural } from "../lib/labels";

const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const kb = (n?: number) => (n ? (n > 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} GB` : n > 1024 ? `${(n / 1024).toFixed(1)} MB` : `${n} KB`) : "");

interface Box { id: string; title: string; sub: string; col: number; warn?: boolean }

const MAX_ROUTES = 8;

/** One sentence: how many tiers, and the main route. */
export function forwardingSummary(f: Forwarding): string {
  if (!f.hops.length) return "No forwarding hops known.";
  const main = f.routes[0];
  const counts = new Set(f.routes.map((r) => r.layers.length - 1));
  const tiers = f.tiers === 0 ? "Forwarders send straight to where data is indexed" : `Data passes through ${counts.size > 1 ? "up to " : ""}${plural(f.tiers, "forwarding tier")} before it is indexed`;
  return `${tiers}${main ? `; most often ${describeRoute(f, main)}` : ""}.`;
}

export function ForwardingView({ f }: { f: Forwarding }) {
  if (!f.hops.length) {
    return <p className="muted small">No forwarding hops in this catalog: build where forwarders&apos; _internal data is searchable (the indexers or Splunk Cloud they send to), or on a forwarder with outputs.conf.</p>;
  }
  const out = new Map<string, Set<string>>();
  for (const h of f.hops) if (!h.routedOnly) out.set(h.from, (out.get(h.from) ?? new Set()).add(h.to));
  const terminals = [...f.nodes.values()].filter((n) => !out.has(n.key) && f.hops.some((h) => h.to === n.key && !h.routedOnly));
  const routed = f.hops.filter((h) => h.routedOnly);
  const indexers = terminals.filter((n) => n.kind === "indexer");
  const grouped = indexers.length > 4;
  const last = f.tiers + 1;

  // Boxes: routes' sources, intermediates by tier, and the destinations.
  const boxOf = new Map<string, string>();
  const boxes: Box[] = [];
  const routes = f.routes.slice(0, MAX_ROUTES);
  routes.forEach((r, i) => {
    const kinds = new Map<string, number>();
    for (const s of r.sources) kinds.set(KIND_LABEL[s.kind], (kinds.get(KIND_LABEL[s.kind]) ?? 0) + 1);
    const id = `route:${i}`;
    boxes.push({ id, col: 0, title: r.sources.length === 1 ? r.sources[0].name : plural(r.sources.length, "forwarder"), sub: [...kinds.entries()].map(([k, n]) => (r.sources.length === 1 ? k : `${n.toLocaleString()} ${k.toLowerCase()}${n === 1 ? "" : "s"}`)).join(", ") });
    for (const s of r.sources) boxOf.set(s.key, id);
  });
  const rest = f.routes.slice(MAX_ROUTES);
  if (rest.length) {
    boxes.push({ id: "route:rest", col: 0, title: plural(rest.reduce((n, r) => n + r.sources.length, 0), "forwarder"), sub: `on ${plural(rest.length, "other route")}` });
    for (const r of rest) for (const s of r.sources) boxOf.set(s.key, "route:rest");
  }
  for (const n of f.intermediates) {
    boxes.push({ id: n.key, col: f.tierOf.get(n.key) ?? 1, title: n.name, sub: KIND_LABEL[n.kind], warn: n.kind === "universal" });
    boxOf.set(n.key, n.key);
  }
  for (const n of terminals) {
    if (n.kind === "indexer" && grouped) { boxOf.set(n.key, "indexers"); continue; }
    boxes.push({ id: n.key, col: last, title: n.name, sub: KIND_LABEL[n.kind] });
    boxOf.set(n.key, n.key);
  }
  if (grouped) boxes.push({ id: "indexers", col: last, title: plural(indexers.length, "indexer"), sub: short(indexers.slice(0, 3).map((n) => n.name).join(", ") + (indexers.length > 3 ? "…" : ""), 34) });

  // Arrows between boxes: seen if any hop between them was seen.
  const arrows = new Map<string, { from: string; to: string; seen: boolean }>();
  for (const h of f.hops) {
    if (h.routedOnly) continue;
    const a = boxOf.get(h.from), b = boxOf.get(h.to);
    if (!a || !b || a === b) continue;
    const k = `${a}>${b}`;
    const x = arrows.get(k) ?? { from: a, to: b, seen: false };
    x.seen ||= h.seen;
    arrows.set(k, x);
  }

  const colW = 250, boxW = 200, rowH = 52, gap = 12;
  const cols = last + 1;
  const pos = new Map<string, { x: number; y: number }>();
  let height = 0;
  for (let c = 0; c < cols; c++) {
    const inCol = boxes.filter((b) => b.col === c);
    inCol.forEach((b, i) => pos.set(b.id, { x: 10 + c * colW, y: 30 + i * (rowH + gap) }));
    height = Math.max(height, 30 + inCol.length * (rowH + gap));
  }
  // An arrow past a column runs in a lane under the boxes, not behind them.
  const skips = [...arrows.values()].filter((a) => (pos.get(a.to)?.x ?? 0) - (pos.get(a.from)?.x ?? 0) > colW * 1.5);
  const lanes = skips.length;
  const laneOf = new Map(skips.map((a, i) => [a, i]));
  const tierName = (c: number) => (c === 0 ? "Forwarders" : c === last ? "Indexed in" : `Forwarding tier ${c}`);
  return (
    <div className="dataflow-forwarding">
      <p>{forwardingSummary(f)}</p>
      {f.loops.length > 0 && <p className="status-label status-warning">Forwarding loop: {f.loops[0]}</p>}
      <svg className="topo-diagram" style={{ maxWidth: cols * colW + 20 }} viewBox={`0 0 ${cols * colW} ${height + lanes * 10 + (lanes ? 6 : 0)}`} role="img" aria-label="Forwarding tiers">
        <desc>{f.routes.map((r) => describeRoute(f, r)).join(". ")}</desc>
        {Array.from({ length: cols }, (_, c) => <text key={c} x={10 + c * colW} y={18} className="topo-diagram-tier">{tierName(c)}</text>)}
        <defs><marker id="fw-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" className="topo-diagram-arrowhead" /></marker></defs>
        {[...arrows.values()].map((a) => {
          const p = pos.get(a.from), q = pos.get(a.to);
          if (!p || !q) return null;
          const x1 = p.x + boxW, y1 = p.y + rowH / 2, x2 = q.x, y2 = q.y + rowH / 2;
          const back = x2 <= x1;
          const lane = laneOf.get(a);
          const ly = height + 4 + (lane ?? 0) * 10;
          const d = lane !== undefined ? `M${x1},${y1} C${x1 + 20},${y1} ${x1 + 10},${ly} ${x1 + 30},${ly} L${x2 - 40},${ly} C${x2 - 15},${ly} ${x2 - 25},${y2} ${x2 - 6},${y2}` : back ? `M${p.x + boxW / 2},${p.y + rowH} C${p.x + boxW / 2},${p.y + rowH + 30} ${q.x + boxW / 2},${q.y + rowH + 30} ${q.x + boxW / 2},${q.y + rowH + 4}` : `M${x1},${y1} C${x1 + 25},${y1} ${x2 - 25},${y2} ${x2 - 6},${y2}`;
          return <path key={`${a.from}>${a.to}`} d={d} className={`topo-diagram-arrow${a.seen ? "" : " configured"}`} markerEnd="url(#fw-arrow)"><title>{a.seen ? "Seen in the last 24 hours" : "In outputs.conf, not seen sending"}</title></path>;
        })}
        {boxes.map((b) => {
          const p = pos.get(b.id)!;
          return (
            <g key={b.id} className="topo-diagram-node static" transform={`translate(${p.x},${p.y})`}>
              <rect width={boxW} height={rowH} rx={6} className={b.warn ? "warn" : ""} />
              <text x={10} y={20} className="topo-diagram-name small">{short(b.title, 26)}</text>
              <text x={10} y={39} className="topo-diagram-sub">{short(b.sub, 30)}</text>
            </g>
          );
        })}
      </svg>
      <p className="small muted">Solid: seen in the last 24 hours (the receiver&apos;s or the sender&apos;s metrics). Dashed: in outputs.conf but not seen sending.</p>

      {routed.length > 0 && <p className="small">Also configured for events transforms route there (not a forwarding tier): {[...new Set(routed.map((h) => `${f.nodes.get(h.from)?.name ?? h.from} → ${f.nodes.get(h.to)?.name ?? h.to}`))].slice(0, 8).join("; ")}{routed.length > 8 ? "…" : ""}.</p>}

      <h2>Routes</h2>
      {/* Wide tables scroll in their own box, not the whole page (phones). */}
      <div className="table-wrap">
      <table className="mini-table"><caption className="visually-hidden">Routes</caption>
        <thead><tr><th>Route</th><th className="num">Forwarders</th></tr></thead>
        <tbody>{f.routes.slice(0, 50).map((r, i) => (
          <tr key={i}><td>{describeRoute(f, r)}{r.sources.length <= 3 && <div className="small muted">{r.sources.map((s) => s.name).join(", ")}</div>}</td><td className="num">{r.sources.length.toLocaleString()}</td></tr>
        ))}</tbody>
      </table>
      </div>

      {f.intermediates.length > 0 && <>
        <h2>Intermediate forwarders</h2>
        <div className="table-wrap">
        <table className="mini-table"><caption className="visually-hidden">Intermediate forwarders</caption>
          <thead><tr><th>Forwarder</th><th>Tier</th><th className="num">Sending to it</th><th>Sends to</th><th>TLS and acknowledgement</th></tr></thead>
          <tbody>{f.intermediates.map((n) => <IntermediateRow key={n.key} f={f} n={n} />)}</tbody>
        </table>
        </div>
      </>}
    </div>
  );
}

function IntermediateRow({ f, n }: { f: Forwarding; n: FwdNode }) {
  const inn = f.hops.filter((h) => h.to === n.key);
  const out = f.hops.filter((h) => h.from === n.key);
  const e = n.entities[0];
  const yes = (v: boolean | null | undefined, label: string) => (v === true ? label : v === false ? `no ${label}` : `${label} not known`);
  return (
    <tr>
      <td>{e ? <Link to={entityPath(e.id)}>{n.name}</Link> : n.name}<div className="small muted">{KIND_LABEL[n.kind]}</div></td>
      <td>{f.tierOf.get(n.key) ?? ""}</td>
      <td className="num">{inn.length.toLocaleString()}</td>
      <td className="small">{out.slice(0, 6).map((h) => <div key={h.to}>{f.nodes.get(h.to)?.name ?? h.to} {h.kb24h ? <span className="muted">{kb(h.kb24h)}/day</span> : null}{!h.seen && <span className="muted"> (configured, not seen)</span>}</div>)}{out.length > 6 && <span className="muted">and {out.length - 6} more</span>}</td>
      <td className="small">{out.length ? [yes(out.every((h) => h.ssl === true) ? true : out.some((h) => h.ssl === false) ? false : undefined, "TLS"), yes(out.every((h) => h.ack === true) ? true : out.some((h) => h.ack === false) ? false : undefined, "acknowledgement")].join(" · ") : ""}</td>
    </tr>
  );
}
