/** A flow chart (Sankey) with a table view: columns of nodes, bands as wide as their value. */
import type { Sankey } from "../lib/sankey";
import "./SankeyChart.css";

const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** ``estimatedFrom``: the column from which values are estimates, not measures (drawn
 * hatched and said so). One scale for every column, so a band is as wide at both ends and
 * widths compare across columns. */
export function SankeyChart({ flow, unit, format = (n) => Math.round(n).toLocaleString(), estimatedFrom }: {
  flow: Sankey; unit: string; format?: (n: number) => string; estimatedFrom?: number;
}) {
  const cols = flow.columns.length;
  const W = 1100, H = 620, nodeW = 14, gap = 6, labelW = 200;
  const colX = flow.columns.map((_, i) => 10 + (i * (W - labelW - 10)) / Math.max(1, cols - 1));
  const layout = new Map<string, { y: number; h: number; scale: number }>();
  // One value-to-height scale: the one that fits the fullest column.
  const byCol = flow.columns.map((_, col) => flow.nodes.filter((n) => n.col === col));
  const scale = Math.min(...byCol.map((ns) => (H - gap * Math.max(0, ns.length - 1)) / (ns.reduce((t, n) => t + n.value, 0) || 1)));
  for (const ns of byCol) {
    let y = 0;
    for (const n of ns) { const h = Math.max(2, n.value * scale); layout.set(n.key, { y, h, scale }); y += h + gap; }
  }
  const outOff = new Map<string, number>(), inOff = new Map<string, number>();
  const label = (k: string) => k.slice(k.indexOf(":") + 1);
  const colOf = (k: string) => Number(k.slice(0, k.indexOf(":")));
  if (!flow.links.length) return <p className="muted">Nothing to show.</p>;
  return (
    <div>
      <svg className="topo-flow" viewBox={`0 0 ${W} ${H + 24}`} role="img" aria-label={`Flows: ${flow.columns.join(" to ")}`}>
        {flow.columns.map((c, i) => <text key={c} x={colX[i]} y={H + 20} className="topo-diagram-tier">{c}{estimatedFrom !== undefined && i >= estimatedFrom ? " (estimated)" : ""}</text>)}
        {flow.links.map((l, i) => {
          const a = layout.get(l.from)!, b = layout.get(l.to)!;
          const wa = l.value * a.scale, wb = l.value * b.scale;
          const ya = a.y + (outOff.get(l.from) ?? 0) + wa / 2, yb = b.y + (inOff.get(l.to) ?? 0) + wb / 2;
          outOff.set(l.from, (outOff.get(l.from) ?? 0) + wa); inOff.set(l.to, (inOff.get(l.to) ?? 0) + wb);
          const x1 = colX[colOf(l.from)] + nodeW, x2 = colX[colOf(l.to)], mid = (x1 + x2) / 2;
          const est = estimatedFrom !== undefined && colOf(l.to) >= estimatedFrom;
          return <path key={i} d={`M${x1},${ya} C${mid},${ya} ${mid},${yb} ${x2},${yb}`} className={`topo-flow-link${est ? " estimated" : ""}`} strokeWidth={Math.max(1, wa)}><title>{`${label(l.from)} → ${label(l.to)}: ${format(l.value)} ${unit}${est ? " (estimated)" : ""}`}</title></path>;
        })}
        {flow.nodes.map((n) => {
          const p = layout.get(n.key)!;
          return (
            <g key={n.key}>
              <rect x={colX[n.col]} y={p.y} width={nodeW} height={p.h} className="topo-flow-node"><title>{`${n.label}: ${format(n.value)} ${unit}`}</title></rect>
              {p.h >= 9 && <text x={colX[n.col] + nodeW + 4} y={p.y + p.h / 2 + 4} className="topo-flow-label">{short(n.label, 30)}</text>}
            </g>
          );
        })}
      </svg>
      <details className="topo-flow-table">
        <summary className="small">As a table</summary>
        <div className="table-wrap">
          <table className="mini-table"><caption className="visually-hidden">{`The flows as a table: from, to and ${unit}`}</caption>
            <thead><tr><th>From</th><th>To</th><th className="num">{unit[0].toUpperCase() + unit.slice(1)}</th></tr></thead>
            <tbody>{flow.links.map((l) => <tr key={`${l.from}>${l.to}`}><td>{label(l.from)}</td><td>{label(l.to)}</td><td className="num">{format(l.value)}</td></tr>)}</tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
