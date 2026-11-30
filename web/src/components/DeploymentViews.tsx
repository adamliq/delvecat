/**
 * Other ways to show deployment servers (prototypes): the tiers as a diagram, apps by
 * server as a matrix (versions, drift, failures), flows from server to index, a tree to
 * browse, and one host's path.
 */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { failedApps, isSilent, type TopoServer } from "../lib/deploymentTopology";
import { entityPath } from "../lib/routes";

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
      pos.set(s.name, { x: 20 + ti * colW, y, h });
      y += h + 18;
    }
    height = Math.max(height, y);
  }
  const arrows: { from: { x: number; y: number; h: number }; to: { x: number; y: number; h: number } }[] = [];
  for (const s of servers) {
    const from = pos.get(s.name);
    for (const d of s.downstream) {
      const to = pos.get(servers.find((x) => x.nodes.some((n) => n.id === d.id) || x.name === d.name)?.name ?? "");
      if (from && to) arrows.push({ from, to });
    }
  }
  return (
    <svg className="topo-diagram" viewBox={`0 0 ${20 + tiers.length * colW} ${height}`} role="img" aria-label="Deployment servers by tier">
      {tiers.map((t, i) => <text key={t} x={20 + i * colW} y={18} className="topo-diagram-tier">Tier {t}</text>)}
      {arrows.map((a, i) => {
        const x1 = a.from.x + boxW, y1 = a.from.y + a.from.h / 2, x2 = a.to.x, y2 = a.to.y + a.to.h / 2;
        return <path key={i} d={`M${x1},${y1} C${x1 + 40},${y1} ${x2 - 40},${y2} ${x2 - 6},${y2}`} className="topo-diagram-arrow" markerEnd="url(#topo-arrow)" />;
      })}
      <defs>
        <marker id="topo-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" className="topo-diagram-arrowhead" /></marker>
      </defs>
      {servers.map((s) => {
        const p = pos.get(s.name)!;
        return (
          <g key={s.id} className="topo-diagram-node" transform={`translate(${p.x},${p.y})`} onClick={() => open(s)} role="button" tabIndex={0}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && open(s)}>
            <title>{`${s.name}: open its server classes`}</title>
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

// --- 2. Matrix ---------------------------------------------------------------------------

interface Cell { version?: string; clients: number; failed: number; served: boolean; entity: Entity }

/** Apps by deployment server: the version each serves, coloured where it differs from the
 * top tier's (drift), with failed installs and apps no class deploys. */
export function AppMatrix({ servers }: { servers: TopoServer[] }) {
  const [q, setQ] = useState("");
  const [onlyDiff, setOnlyDiff] = useState(false);
  const cells = useMemo(() => {
    const m = new Map<string, Map<string, Cell>>();
    for (const s of servers) {
      const add = (app: Entity, clients: number, failed: number, served: boolean) => {
        const row = m.get(app.name) ?? new Map<string, Cell>();
        const c = row.get(s.id);
        if (c) { c.clients += clients; c.failed += failed; c.served ||= served; }
        else row.set(s.id, { version: prop<string>(app, "version"), clients, failed, served, entity: app });
        m.set(app.name, row);
      };
      const seen = new Set<string>();
      for (const c of s.classes) for (const a of c.apps) {
        if (seen.has(a.app.name)) continue; // once per server: clients are the app's own
        seen.add(a.app.name);
        add(a.app, a.clients.length, a.failed.length, true);
      }
      for (const a of s.unserved) add(a, 0, 0, false);
    }
    return m;
  }, [servers]);
  const reference = (row: Map<string, Cell>) => servers.map((s) => row.get(s.id)?.version).find(Boolean);
  const rows = [...cells.entries()]
    .filter(([name]) => !q || name.toLowerCase().includes(q.toLowerCase()))
    .filter(([, row]) => !onlyDiff || [...row.values()].some((c) => c.version !== reference(row) || c.failed || !c.served))
    .sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true }));
  return (
    <div>
      <div className="topo-toolbar">
        <input type="search" placeholder="Filter apps" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter apps" />
        <label><input type="checkbox" checked={onlyDiff} onChange={(e) => setOnlyDiff(e.target.checked)} /> Only differences, failures and apps no class deploys</label>
        <span className="muted small">{plural(rows.length, "app")}</span>
      </div>
      <div className="table-wrap topo-matrix-wrap">
        <table className="mini-table topo-matrix">
          <thead><tr><th>App</th>{servers.map((s) => <th key={s.id} title={s.nodes.map((n) => n.name).join(", ")}>{s.nodes.length > 1 ? `Cluster (${s.nodes.length})` : s.name}<div className="muted small">tier {s.tier ?? "?"}</div></th>)}</tr></thead>
          <tbody>
            {rows.slice(0, 400).map(([name, row]) => {
              const ref = reference(row);
              return (
                <tr key={name}>
                  <th scope="row">{name}</th>
                  {servers.map((s) => {
                    const c = row.get(s.id);
                    if (!c) return <td key={s.id} className="muted">·</td>;
                    const cls = c.failed ? "critical" : c.version !== ref ? "warn" : !c.served ? "idle" : "";
                    return (
                      <td key={s.id} className={`topo-cell ${cls}`}>
                        <Link to={entityPath(c.entity.id)} title={`${c.served ? `on ${c.clients} clients` : "no class deploys it"}${c.failed ? `, failed on ${c.failed}` : ""}`}>{c.version ?? "?"}</Link>
                        <div className="small muted">{c.served ? c.clients.toLocaleString() : "unused"}{c.failed ? <span className="critical-text"> ✖{c.failed}</span> : null}</div>
                      </td>
                    );
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {rows.length > 400 && <p className="small muted">The first 400 shown; filter to narrow.</p>}
      <p className="small muted">Cells: the version served and on how many clients. Amber: a version other than the top tier's. Red: failed installs. Grey: on disk, no class deploys it.</p>
    </div>
  );
}

// --- 3. Flow -----------------------------------------------------------------------------

interface FNode { key: string; label: string; col: number; value: number; y?: number; h?: number }
interface FLink { from: string; to: string; value: number }

/** Server → server class → app → index, band widths by hosts; the smallest grouped as Other. */
export function FlowView({ servers }: { servers: TopoServer[] }) {
  const [only, setOnly] = useState(servers[0]?.id ?? "");
  const shown = servers.filter((s) => !only || s.id === only);
  const { nodes, links } = useMemo(() => buildFlow(shown), [shown]);
  const W = 1100, colX = [10, 290, 570, 850], nodeW = 14, H = 620, gap = 6;
  for (let col = 0; col < 4; col++) {
    const ns = nodes.filter((n) => n.col === col);
    const total = ns.reduce((t, n) => t + n.value, 0) || 1;
    const scale = (H - gap * (ns.length - 1)) / total;
    let y = 0;
    for (const n of ns) { n.h = Math.max(2, n.value * scale); n.y = y; y += n.h + gap; }
  }
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const outOff = new Map<string, number>(), inOff = new Map<string, number>();
  const scaleOf = (n: FNode) => (n.h ?? 0) / (n.value || 1);
  return (
    <div>
      <div className="topo-toolbar">
        <label>Deployment server <select value={only} onChange={(e) => setOnly(e.target.value)}>
          <option value="">All</option>
          {servers.map((s) => <option key={s.id} value={s.id}>{s.nodes.length > 1 ? `Cluster of ${s.nodes.map((n) => n.name).join(", ")}` : s.name}</option>)}
        </select></label>
        <span className="muted small">Widths: hosts. Columns: server, server class, app, index. The smallest are grouped as Other.</span>
      </div>
      <svg className="topo-flow" viewBox={`0 0 ${W} ${H + 20}`} role="img" aria-label="Flows from deployment server to index">
        {links.map((l, i) => {
          const a = byKey.get(l.from)!, b = byKey.get(l.to)!;
          const wa = l.value * scaleOf(a), wb = l.value * scaleOf(b);
          const ya = a.y! + (outOff.get(a.key) ?? 0) + wa / 2, yb = b.y! + (inOff.get(b.key) ?? 0) + wb / 2;
          outOff.set(a.key, (outOff.get(a.key) ?? 0) + wa); inOff.set(b.key, (inOff.get(b.key) ?? 0) + wb);
          const x1 = colX[a.col] + nodeW, x2 = colX[b.col], mid = (x1 + x2) / 2;
          return <path key={i} d={`M${x1},${ya} C${mid},${ya} ${mid},${yb} ${x2},${yb}`} className="topo-flow-link" strokeWidth={Math.max(1, Math.min(wa, wb))}><title>{`${a.label} → ${b.label}: ${l.value.toLocaleString()} hosts`}</title></path>;
        })}
        {nodes.map((n) => (
          <g key={n.key}>
            <rect x={colX[n.col]} y={n.y} width={nodeW} height={n.h} className="topo-flow-node"><title>{`${n.label}: ${n.value.toLocaleString()} hosts`}</title></rect>
            {(n.h ?? 0) >= 9 && <text x={colX[n.col] + nodeW + 4} y={(n.y ?? 0) + (n.h ?? 0) / 2 + 4} className="topo-flow-label">{short(n.label, 30)}</text>}
          </g>
        ))}
      </svg>
    </div>
  );
}

const TOP = [Infinity, 14, 18, 14];

export function buildFlow(servers: TopoServer[]): { nodes: FNode[]; links: FLink[] } {
  const raw = new Map<string, number>(); // "col|from|to" -> hosts
  const add = (k: string, v: number) => raw.set(k, (raw.get(k) ?? 0) + v);
  for (const s of servers) {
    const sName = s.nodes.length > 1 ? "Cluster" : s.name;
    for (const c of s.classes) {
      add(`0|${sName}|${c.cls.name}`, c.clients.length);
      for (const a of c.apps) {
        add(`1|${c.cls.name}|${a.app.name}`, c.clients.length);
        const idx = [...new Set(a.inputs.map((i) => prop<string>(i, "index") ?? "main"))];
        for (const ix of idx) add(`2|${a.app.name}|${ix}`, c.clients.length / idx.length);
      }
    }
  }
  // Keep the largest per column; group the rest as Other.
  const totals: Map<string, number>[] = [new Map(), new Map(), new Map(), new Map()];
  for (const [k, v] of raw) {
    const [c, from, to] = k.split("|");
    const col = Number(c);
    totals[col].set(from, (totals[col].get(from) ?? 0) + v);
    totals[col + 1].set(to, (totals[col + 1].get(to) ?? 0) + v);
  }
  const keep = totals.map((t, col) => new Set([...t.entries()].sort((a, b) => b[1] - a[1]).slice(0, TOP[col]).map(([n]) => n)));
  const name = (col: number, n: string) => (keep[col].has(n) ? n : "Other");
  const links = new Map<string, FLink>();
  for (const [k, v] of raw) {
    if (!v) continue;
    const [c, from, to] = k.split("|");
    const col = Number(c);
    const f = `${col}:${name(col, from)}`, t = `${col + 1}:${name(col + 1, to)}`;
    const l = links.get(`${f}>${t}`) ?? { from: f, to: t, value: 0 };
    l.value += v;
    links.set(`${f}>${t}`, l);
  }
  const out = new Map<string, number>(), inn = new Map<string, number>();
  for (const l of links.values()) { out.set(l.from, (out.get(l.from) ?? 0) + l.value); inn.set(l.to, (inn.get(l.to) ?? 0) + l.value); }
  const keys = new Set([...out.keys(), ...inn.keys()]);
  const nodes: FNode[] = [...keys].map((k) => ({ key: k, label: k.slice(k.indexOf(":") + 1), col: Number(k.split(":")[0]), value: Math.max(out.get(k) ?? 0, inn.get(k) ?? 0) }));
  nodes.sort((a, b) => a.col - b.col || (a.label === "Other" ? 1 : b.label === "Other" ? -1 : b.value - a.value));
  return { nodes, links: [...links.values()].sort((a, b) => (nodes.findIndex((n) => n.key === a.from) - nodes.findIndex((n) => n.key === b.from)) || (nodes.findIndex((n) => n.key === a.to) - nodes.findIndex((n) => n.key === b.to))) };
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
export function HostPath({ catalog, servers }: { catalog: Catalog; servers: TopoServer[] }) {
  const [q, setQ] = useState("");
  const [host, setHost] = useState<Entity | undefined>();
  const clients = useMemo(() => servers.flatMap((s) => s.clients), [servers]);
  const matches = q.length >= 2 ? clients.filter((c) => (c.displayName ?? c.name).toLowerCase().includes(q.toLowerCase())).slice(0, 12) : [];
  const path = host ? hostPath(catalog, servers, host) : undefined;
  return (
    <div>
      <div className="topo-toolbar">
        <input type="search" placeholder={`Find a host (${clients.length.toLocaleString()})`} value={q} onChange={(e) => { setQ(e.target.value); setHost(undefined); }} aria-label="Find a host" />
        {matches.length > 0 && !host && <span className="chips">{matches.map((c) => <button key={c.id} type="button" className="chip" onClick={() => { setHost(c); setQ(c.displayName ?? c.name); }}>{c.displayName ?? c.name}</button>)}</span>}
      </div>
      {path && host && (
        <div className="topo-hostpath">
          <div><h3>Deployment server</h3><p>{path.server}</p>
            <p className="small">{isSilent(host) ? <span className="status-label status-warning">not phoning home</span> : "phoning home"}{prop<string>(host, "lastPhoneHome") ? ` · last ${new Date(prop<string>(host, "lastPhoneHome")!).toLocaleString()}` : ""}</p></div>
          <div><h3>Server classes</h3><ul>{path.classes.map((c) => <li key={c.id}><Link to={entityPath(c.id)}>{c.name}</Link></li>)}</ul></div>
          <div><h3>Apps</h3><ul>{path.apps.map((a) => <li key={a.id} className={failedApps(host).includes(a.name) ? "critical-text" : ""}><Link to={entityPath(a.id)}>{a.displayName ?? a.name}</Link>{failedApps(host).includes(a.name) ? " ✖ failed" : ""}</li>)}</ul></div>
          <div><h3>Inputs → index</h3><ul>{path.inputs.map((i) => <li key={i.id}><Link to={entityPath(i.id)}>{short(prop<string>(i, "stanza") ?? i.name, 40)}</Link> <span className="muted small">→ {prop<string>(i, "index") ?? "main"}</span></li>)}</ul></div>
          <div><h3>Sends to</h3><ul>{path.outputs.map((o) => <li key={o.id}><Link to={entityPath(o.id)}>{o.displayName ?? o.name}</Link><div className="muted small">{(prop<string[]>(o, "servers") ?? []).join(", ")}</div></li>)}</ul>{!path.outputs.length && <p className="muted small">Not known</p>}</div>
        </div>
      )}
      {!host && <p className="muted small">Type at least two letters of a host name.</p>}
    </div>
  );
}

export function hostPath(catalog: Catalog, servers: TopoServer[], host: Entity) {
  const s = servers.find((x) => x.nodes.some((n) => n.id === host.instance));
  const uniq = (es: (Entity | undefined)[], type: string) => [...new Map(es.filter((e): e is Entity => e?.type === type).map((e) => [e.id, e])).values()];
  const classes = uniq(catalog.edgesFrom(host.id).filter((x) => x.type === "memberOf").map((x) => catalog.byId.get(x.to)), "serverClass");
  const apps = uniq(catalog.edgesTo(host.id).filter((x) => x.type === "deploys").map((x) => catalog.byId.get(x.from)), "deploymentApp");
  const from = (a: Entity, type: string) => catalog.edgesFrom(a.id).filter((x) => x.type === "deploys").map((x) => catalog.byId.get(x.to)).filter((e): e is Entity => e?.type === type);
  const inputs = uniq(apps.flatMap((a) => from(a, "input")), "input");
  const outputs = uniq(apps.flatMap((a) => from(a, "outputGroup")), "outputGroup");
  return { server: s ? (s.nodes.length > 1 ? `Cluster of ${s.nodes.map((n) => n.name).join(", ")} (via ${s.nodes.find((n) => n.id === host.instance)?.name})` : s.name) : host.instance, classes, apps, inputs, outputs };
}
