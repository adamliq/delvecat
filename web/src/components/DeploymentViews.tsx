/**
 * Ways to show deployment servers: the tiers as a diagram, apps by server as a matrix
 * (versions, drift, failures), flows from server to index, a tree to browse, and one
 * host's path. The models are in lib/deploymentViews.
 */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { failedApps, isSilent, type TopoServer } from "../lib/deploymentTopology";
import { entityPath } from "../lib/routes";
import { appMatrix, buildFlow, cellState, hostPath, serverLabel, type CellState } from "../lib/deploymentViews";

const prop = <T,>(e: Entity, k: string) => (e.properties as Record<string, unknown> | undefined)?.[k] as T | undefined;
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

// --- 1. Tier diagram ---------------------------------------------------------------------

/** The deployment servers by tier, clusters as one box with their nodes, arrows where apps
 * pass from one tier to the next; problems as badges. */
export function TierDiagram({ servers, open }: { servers: TopoServer[]; open: (s: TopoServer) => void }) {
  const tiers = [...new Set(servers.map((s) => s.tier ?? 1))].sort((a, b) => a - b);
  const colW = 300;
  const boxW = 240;
  const rowH = (s: TopoServer) => 84 + (s.nodes.length > 1 ? 22 : 0);
  const pos = new Map<string, { x: number; y: number; h: number }>();
  let height = 0;
  for (const [ti, t] of tiers.entries()) {
    let y = 30;
    for (const s of servers.filter((x) => (x.tier ?? 1) === t)) {
      const h = rowH(s);
      pos.set(s.id, { x: 20 + ti * colW, y, h });
      y += h + 18;
    }
    height = Math.max(height, y);
  }
  const arrows: { from: { x: number; y: number; h: number }; to: { x: number; y: number; h: number } }[] = [];
  for (const s of servers) {
    const from = pos.get(s.id);
    for (const d of s.downstream) {
      const to = pos.get(servers.find((x) => x.nodes.some((n) => n.id === d.id) || x.name === d.name)?.id ?? "");
      if (from && to) arrows.push({ from, to });
    }
  }
  return (
    <svg className="topo-diagram" viewBox={`0 0 ${20 + tiers.length * colW} ${height}`} role="img" aria-label="Deployment servers by tier">
      <desc>{servers.map((s) => `${serverLabel(s)}${s.downstream.length ? ` passes apps to ${s.downstream.map((d) => d.name).join(", ")}` : ""}`).join(". ")}</desc>
      {tiers.map((t, i) => <text key={t} x={20 + i * colW} y={18} className="topo-diagram-tier">Tier {t}</text>)}
      {arrows.map((a, i) => {
        const x1 = a.from.x + boxW, y1 = a.from.y + a.from.h / 2, x2 = a.to.x, y2 = a.to.y + a.to.h / 2;
        return <path key={i} d={`M${x1},${y1} C${x1 + 40},${y1} ${x2 - 40},${y2} ${x2 - 6},${y2}`} className="topo-diagram-arrow" markerEnd="url(#topo-arrow)" />;
      })}
      <defs>
        <marker id="topo-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" className="topo-diagram-arrowhead" /></marker>
      </defs>
      {servers.map((s) => {
        const p = pos.get(s.id)!;
        return (
          <g key={s.id} className="topo-diagram-node" transform={`translate(${p.x},${p.y})`} onClick={() => open(s)} role="button" tabIndex={0}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && open(s)}>
            <title>{`${serverLabel(s)}: ${s.silent.length} clients not phoning home, ${s.failedInstalls} failed installs. Open its server classes.`}</title>
            <rect width={boxW} height={p.h} rx={8} className={s.failedInstalls ? "critical" : s.silent.length ? "warn" : ""} />
            <text x={12} y={22} className="topo-diagram-name">{short(s.nodes.length > 1 ? "Cluster" : s.name, 28)}</text>
            {s.nodes.length > 1 && <text x={12} y={42} className="topo-diagram-sub">{short(s.nodes.map((n) => n.name).join(" · "), 34)}</text>}
            <text x={12} y={p.h - 38} className="topo-diagram-sub">{plural(s.classes.length, "class", "classes")} · {plural(s.clients.length, "client")}</text>
            <text x={12} y={p.h - 16} className="topo-diagram-sub">
              {s.silent.length ? <tspan className="warn-text">{s.silent.length} silent </tspan> : null}
              {s.failedInstalls ? <tspan className="critical-text">{s.failedInstalls} failed </tspan> : null}
              {!s.silent.length && !s.failedInstalls ? "no problems" : ""}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

// --- 2. Apps by server -------------------------------------------------------------------

const STATE_CLASS: Record<CellState, string> = { failed: "critical", drift: "warn", unused: "idle", ok: "" };
const ROWS = 400;

/** Apps by deployment server: the version each serves, marked where it differs from the
 * top tier's (drift), with failed installs and apps no class deploys. */
export function AppMatrix({ servers }: { servers: TopoServer[] }) {
  const [q, setQ] = useState("");
  const [onlyDiff, setOnlyDiff] = useState(false);
  const all = useMemo(() => appMatrix(servers), [servers]);
  const rows = all.filter((r) => (!q || r.name.toLowerCase().includes(q.toLowerCase())) && (!onlyDiff || r.differs));
  return (
    <div>
      <div className="topo-toolbar">
        <input type="search" placeholder="Filter apps" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter apps" />
        <label><input type="checkbox" checked={onlyDiff} onChange={(e) => setOnlyDiff(e.target.checked)} /> Only differences, failures and apps no class deploys</label>
        <span className="muted small">{plural(rows.length, "app")}{rows.length !== all.length ? ` of ${all.length.toLocaleString()}` : ""}</span>
      </div>
      <div className="table-wrap topo-matrix-wrap">
        <table className="mini-table topo-matrix">
          <thead><tr><th>App</th>{servers.map((s) => <th key={s.id} title={serverLabel(s)}>{s.nodes.length > 1 ? `Cluster (${s.nodes.length})` : s.name}<div className="muted small">{s.tier !== undefined ? `tier ${s.tier}` : ""}</div></th>)}</tr></thead>
          <tbody>
            {rows.slice(0, ROWS).map((r) => (
              <tr key={r.name}>
                <th scope="row">{r.name}</th>
                {servers.map((s) => {
                  const c = r.cells.get(s.id);
                  if (!c) return <td key={s.id} className="muted" aria-label="not on this server">·</td>;
                  const state = cellState(c, r.reference);
                  const what = state === "failed" ? `failed on ${c.failed}` : state === "drift" ? `differs from ${r.reference ?? "the top tier"}` : state === "unused" ? "no class deploys it" : "";
                  return (
                    <td key={s.id} className={`topo-cell ${STATE_CLASS[state]}`}>
                      <Link to={entityPath(c.entity.id)} title={[c.served ? `on ${plural(c.clients, "client")}` : "", what].filter(Boolean).join(", ")}>{c.version ?? "?"}</Link>
                      {state === "drift" && <span className="warn-text" aria-label={what}> ≠</span>}
                      <div className="small muted">{c.served ? c.clients.toLocaleString() : "unused"}{c.failed ? <span className="critical-text"> ✖{c.failed}</span> : null}</div>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > ROWS && <p className="small muted">The first {ROWS} shown; filter to narrow.</p>}
      <p className="small muted">Each cell: the version that server serves, and on how many clients. <span className="topo-key warn">≠ amber</span> a version other than the top tier's; <span className="topo-key critical">✖ red</span> failed installs; <span className="topo-key idle">grey</span> on the server but no class deploys it; · not on that server.</p>
    </div>
  );
}

// --- 3. Flows -----------------------------------------------------------------------------

/** Server → server class → app → index, widths by hosts; the smallest grouped as Other. With
 * every server at once the server classes are left out (too many to tell apart). */
export function FlowView({ servers }: { servers: TopoServer[] }) {
  const [only, setOnly] = useState(servers[0]?.id ?? "");
  const shown = useMemo(() => servers.filter((s) => !only || s.id === only), [servers, only]);
  const flow = useMemo(() => buildFlow(shown, !!only), [shown, only]);
  const cols = flow.columns.length;
  const W = 1100, H = 620, nodeW = 14, gap = 6, labelW = 200;
  const colX = flow.columns.map((_, i) => 10 + (i * (W - labelW - 10)) / (cols - 1));
  const layout = new Map<string, { y: number; h: number; scale: number }>();
  for (let col = 0; col < cols; col++) {
    const ns = flow.nodes.filter((n) => n.col === col);
    const total = ns.reduce((t, n) => t + n.value, 0) || 1;
    const scale = (H - gap * (ns.length - 1)) / total;
    let y = 0;
    for (const n of ns) { const h = Math.max(2, n.value * scale); layout.set(n.key, { y, h, scale }); y += h + gap; }
  }
  const outOff = new Map<string, number>(), inOff = new Map<string, number>();
  const label = (k: string) => k.slice(k.indexOf(":") + 1);
  return (
    <div>
      <div className="topo-toolbar">
        <label>Deployment server <select value={only} onChange={(e) => setOnly(e.target.value)}>
          {servers.map((s) => <option key={s.id} value={s.id}>{serverLabel(s)}</option>)}
          <option value="">All (without server classes)</option>
        </select></label>
        <span className="muted small">Widths: hosts. The smallest of each column are grouped as Other. An app's hosts are split between the indexes its inputs write to.</span>
      </div>
      <svg className="topo-flow" viewBox={`0 0 ${W} ${H + 24}`} role="img" aria-label={`Flows: ${flow.columns.join(" to ")}`}>
        {flow.columns.map((c, i) => <text key={c} x={colX[i]} y={H + 20} className="topo-diagram-tier">{c}</text>)}
        {flow.links.map((l, i) => {
          const a = layout.get(l.from)!, b = layout.get(l.to)!;
          const wa = l.value * a.scale, wb = l.value * b.scale;
          const ya = a.y + (outOff.get(l.from) ?? 0) + wa / 2, yb = b.y + (inOff.get(l.to) ?? 0) + wb / 2;
          outOff.set(l.from, (outOff.get(l.from) ?? 0) + wa); inOff.set(l.to, (inOff.get(l.to) ?? 0) + wb);
          const x1 = colX[Number(l.from.split(":")[0])] + nodeW, x2 = colX[Number(l.to.split(":")[0])], mid = (x1 + x2) / 2;
          return <path key={i} d={`M${x1},${ya} C${mid},${ya} ${mid},${yb} ${x2},${yb}`} className="topo-flow-link" strokeWidth={Math.max(1, Math.min(wa, wb))}><title>{`${label(l.from)} → ${label(l.to)}: ${Math.round(l.value).toLocaleString()} hosts`}</title></path>;
        })}
        {flow.nodes.map((n) => {
          const p = layout.get(n.key)!;
          return (
            <g key={n.key}>
              <rect x={colX[n.col]} y={p.y} width={nodeW} height={p.h} className="topo-flow-node"><title>{`${n.label}: ${Math.round(n.value).toLocaleString()} hosts`}</title></rect>
              {p.h >= 9 && <text x={colX[n.col] + nodeW + 4} y={p.y + p.h / 2 + 4} className="topo-flow-label">{short(n.label, 30)}</text>}
            </g>
          );
        })}
      </svg>
      <details className="topo-flow-table">
        <summary className="small">As a table</summary>
        <table className="mini-table">
          <thead><tr><th>From</th><th>To</th><th className="num">Hosts</th></tr></thead>
          <tbody>{flow.links.map((l) => <tr key={`${l.from}>${l.to}`}><td>{label(l.from)}</td><td>{label(l.to)}</td><td className="num">{Math.round(l.value).toLocaleString()}</td></tr>)}</tbody>
        </table>
      </details>
    </div>
  );
}

// --- 4. Tree -----------------------------------------------------------------------------

/** Server → class → app → input, opened level by level, with a search. */
export function TopoTree({ servers }: { servers: TopoServer[] }) {
  const [q, setQ] = useState("");
  const m = (s: string) => !q || s.toLowerCase().includes(q.toLowerCase());
  return (
    <div>
      <div className="topo-toolbar">
        <input type="search" placeholder="Find a class, app, input or index" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Find in the tree" />
      </div>
      <ul className="topo-tree">
        {servers.map((s) => {
          const classes = s.classes.filter((c) => m(c.cls.name) || c.apps.some((a) => m(a.app.name) || a.inputs.some((i) => m(i.name) || m(prop<string>(i, "index") ?? ""))));
          if (q && !classes.length) return null;
          return (
            <li key={s.id}>
              <details open={!!q || servers.length === 1}>
                <summary><strong>{s.nodes.length > 1 ? `Cluster of ${s.nodes.map((n) => n.name).join(", ")}` : s.name}</strong> <span className="muted small">tier {s.tier ?? "?"} · {plural(classes.length, "class", "classes")} · {plural(s.clients.length, "client")}</span></summary>
                <ul>
                  {classes.map((c) => (
                    <li key={c.cls.id}>
                      <details open={!!q}>
                        <summary>{c.cls.name} <span className="muted small">{plural(c.clients.length, "client")}{c.silent.length ? ` · ${c.silent.length} silent` : ""}</span></summary>
                        <ul>
                          {c.apps.filter((a) => !q || m(c.cls.name) || m(a.app.name) || a.inputs.some((i) => m(i.name) || m(prop<string>(i, "index") ?? ""))).map((a) => (
                            <li key={a.app.id}>
                              <details>
                                <summary><Link to={entityPath(a.app.id)}>{a.app.displayName ?? a.app.name}</Link> <span className="muted small">{prop<string>(a.app, "version") ?? ""} · {plural(a.inputs.length, "input")}{a.failed.length ? ` · failed on ${a.failed.length}` : ""}</span></summary>
                                <ul>{a.inputs.map((i) => <li key={i.id}><Link to={entityPath(i.id)}>{prop<string>(i, "stanza") ?? i.name}</Link> <span className="muted small">→ {prop<string>(i, "index") ?? "main"}{prop<string>(i, "sourcetype") ? ` · ${prop<string>(i, "sourcetype")}` : ""}</span></li>)}</ul>
                              </details>
                            </li>
                          ))}
                        </ul>
                      </details>
                    </li>
                  ))}
                </ul>
              </details>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

// --- 5. Host ------------------------------------------------------------------------------

/** One forwarder's path: its deployment server, classes, apps, inputs, indexes and where
 * the data goes; whether it phones home and which installs failed. */
export function HostPath({ catalog, servers, hostId, setHostId }: { catalog: Catalog; servers: TopoServer[]; hostId?: string; setHostId: (id: string | undefined) => void }) {
  const chosen = hostId ? catalog.byId.get(hostId) : undefined;
  const host = chosen?.type === "deploymentClient" ? chosen : undefined;
  const [q, setQ] = useState(host ? host.displayName ?? host.name : "");
  const clients = useMemo(() => servers.flatMap((s) => s.clients), [servers]);
  const matches = q.length >= 2 && !host ? clients.filter((c) => (c.displayName ?? c.name).toLowerCase().includes(q.toLowerCase())).slice(0, 12) : [];
  const path = host ? hostPath(catalog, servers, host) : undefined;
  const failed = host ? failedApps(host) : [];
  return (
    <div>
      <div className="topo-toolbar">
        <input type="search" placeholder={`Find a host (${clients.length.toLocaleString()})`} value={q} onChange={(e) => { setQ(e.target.value); if (host) setHostId(undefined); }} aria-label="Find a host" />
        {matches.length > 0 && <span className="chips">{matches.map((c) => <button key={c.id} type="button" className="chip" onClick={() => { setHostId(c.id); setQ(c.displayName ?? c.name); }}>{c.displayName ?? c.name}</button>)}</span>}
        {q.length >= 2 && !host && !matches.length && <span className="muted small">No host matches.</span>}
      </div>
      {path && host && (
        <div className="topo-hostpath">
          <div><h3>Deployment server</h3><p>{path.server}</p>
            <p className="small">{isSilent(host) ? <span className="status-label status-warning">not phoning home</span> : "phoning home"}{prop<string>(host, "lastPhoneHome") ? ` · last ${new Date(prop<string>(host, "lastPhoneHome")!).toLocaleString()}` : ""}</p>
            <p className="small"><Link to={entityPath(host.id)}>Open the host's page</Link></p></div>
          <div><h3>Server classes</h3><ul>{path.classes.map((c) => <li key={c.id}><Link to={entityPath(c.id)}>{c.name}</Link></li>)}</ul>{!path.classes.length && <p className="muted small">None</p>}</div>
          <div><h3>Apps</h3><ul>{path.apps.map((a) => <li key={a.id} className={failed.includes(a.name) ? "critical-text" : ""}><Link to={entityPath(a.id)}>{a.displayName ?? a.name}</Link>{failed.includes(a.name) ? " ✖ failed" : ""}</li>)}</ul>{!path.apps.length && <p className="muted small">None</p>}</div>
          <div><h3>Inputs → index</h3><ul>{path.inputs.map((i) => <li key={i.id}><Link to={entityPath(i.id)} title={prop<string>(i, "stanza") ?? i.name}>{short(prop<string>(i, "stanza") ?? i.name, 40)}</Link> <span className="muted small">→ {prop<string>(i, "index") ?? "main"}</span></li>)}</ul>{!path.inputs.length && <p className="muted small">Not known (no inputs.conf read in its apps)</p>}</div>
          <div><h3>Sends to</h3><ul>{path.outputs.map((o) => <li key={o.id}><Link to={entityPath(o.id)}>{o.displayName ?? o.name}</Link><div className="muted small">{(prop<string[]>(o, "servers") ?? []).join(", ")}</div></li>)}</ul>{!path.outputs.length && <p className="muted small">Not known (no outputs.conf in its apps)</p>}</div>
        </div>
      )}
      {!host && <p className="muted small">Type at least two letters of a host name.</p>}
    </div>
  );
}
