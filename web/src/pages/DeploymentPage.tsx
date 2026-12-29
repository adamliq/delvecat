import { onTabKeys } from "../lib/tabKeys";
import { BloomGraph } from "../components/BloomGraph";
import { deploymentModel } from "../lib/deploymentGraph";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import type { Catalog } from "../lib/catalog";
import { failedApps, isSilent, topology, type TopoApp, type TopoServer } from "../lib/deploymentTopology";
import { entityPath, searchPath } from "../lib/routes";
import { plural, prop, typeLabel } from "../lib/labels";
import { AppMatrix, FlowView, HostPath, TierDiagram, TopoTree } from "../components/DeploymentViews";
import { useUrlState } from "../lib/urlState";
import { FleetView } from "../components/FleetView";
import { oneOf } from "../lib/params";
import "./DeploymentPage.css";

/** The views below the tier diagram. */
const VIEWS = [
  ["matrix", "Apps by server"],
  ["bands", "Server classes"],
  ["flow", "Flows"],
  ["tree", "Tree"],
  ["host", "Host"],
  ["graph", "Graph"],
  ["fleet", "Fleet"],
] as const;
const VIEW_IDS = VIEWS.map(([id]) => id);

/** Deployment servers, their tiers, server classes, apps, clients and where data goes. */
export function DeploymentPage() {
  const { catalog } = useCatalog();
  const [params, setParam] = useUrlState();
  const servers = useMemo(() => topology(catalog), [catalog]);
  const graphModel = useMemo(() => deploymentModel(catalog), [catalog]);
  // An unknown view (an old or mistyped link) shows the default one.
  const view = oneOf(params.get("view"), VIEW_IDS, "matrix");
  const selected = params.get("sel") ? catalog.byId.get(params.get("sel")!) : undefined;
  const select = (id: string | null) => setParam({ sel: id });
  if (!servers.length) {
    return (
      <div className="deployment-page">
        <h1>Deployment topology</h1>
        <p className="muted">No deployment server in this catalog: build on a Deployment Server (its server classes, apps and clients), or import its catalog.</p>
      </div>
    );
  }
  const all = (f: (s: TopoServer) => number) => servers.reduce((n, s) => n + f(s), 0);
  // A machine that is a client of two deployment servers is one client: its memberships share
  // its name (the client GUID), as on the Servers page.
  const machines = (f: (s: TopoServer) => Entity[]) => new Set(servers.flatMap((s) => f(s).map((c) => c.name))).size;
  // By name: each server holds its own copy of an app.
  const apps = new Set(servers.flatMap((s) => [...s.classes.flatMap((c) => c.apps.map((a) => a.app.name)), ...s.unserved.map((a) => a.name)])).size;
  return (
    <div className="deployment-page">
      <h1>Deployment topology</h1>
      <p className="lede">The deployment servers by tier (select one for its server classes), then: apps by server (versions and drift), server classes, flows from server to index, a tree to browse, one host's path, and the fleet's hygiene (empty server classes, clients in no class, machines on two servers, unmanaged forwarders, clients per server). Servers of one tier serving the same classes and app versions are shown as one cluster: Splunk does not record clusters, so this is inferred.</p>
      <div className="chips topo-summary">
        <span className="chip">{plural(all((s) => s.nodes.length), "deployment server")}</span>
        {servers.some((s) => s.nodes.length > 1) && <span className="chip">{plural(servers.filter((s) => s.nodes.length > 1).length, "cluster")}</span>}
        <span className="chip">{plural(all((s) => s.classes.length), "server class", "server classes")}</span>
        <span className="chip">{plural(apps, "app")}</span>
        <span className="chip">{plural(machines((s) => s.clients), "client")}</span>
        {machines((s) => s.silent) > 0 && <span className="chip chip-warn">{plural(machines((s) => s.silent), "client")} not phoning home</span>}
        {all((s) => s.failedInstalls) > 0 && <span className="chip chip-warn">{plural(all((s) => s.failedInstalls), "failed install")}</span>}
        {all((s) => s.unserved.length) > 0 && <span className="chip">{plural(all((s) => s.unserved.length), "app")} no class deploys</span>}
      </div>
      <TierDiagram servers={servers} open={(s) => setParam({ view: "bands", open: s.id })} />
      <div className="tabs topo-tabs" role="tablist" aria-label="Views" onKeyDown={onTabKeys}>
        {VIEWS.map(([id, label]) => (
          <button key={id} id={`deployment-tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls="deployment-panel" tabIndex={view === id ? 0 : -1} className={view === id ? "tab active" : "tab"}
            onClick={() => setParam({ view: id })}>{label}</button>
        ))}
      </div>
      <div id="deployment-panel" role="tabpanel" aria-labelledby={`deployment-tab-${view}`}>
      {view === "matrix" && <AppMatrix servers={servers} />}
      {view === "fleet" && <FleetView catalog={catalog} />}
      {view === "flow" && <FlowView servers={servers} />}
      {view === "tree" && <TopoTree servers={servers} />}
      {view === "graph" && <h2 className="visually-hidden">Graph</h2>}
      {view === "graph" && <BloomGraph model={graphModel} catalog={catalog} start={params.get("start") ?? undefined}
        setStart={(id) => setParam({ start: id })} />}
      {view === "host" && <HostPath catalog={catalog} servers={servers} hostId={params.get("host") ?? undefined} setHostId={(id) => setParam({ host: id })} />}
      {view === "bands" && <div className={selected ? "topo-layout with-panel" : "topo-layout"}>
        <div className="topo-servers">
          {servers.map((s) => (
            <ServerBand key={s.id} s={s} selected={selected?.id} select={select}
              open={servers.length === 1 || params.get("open") === s.id || (!!selected && s.nodes.some((n) => n.id === selected.instance))}
              toggle={(on) => { if (on) setParam({ open: s.id }); else if (params.get("open") === s.id) setParam({ open: null }); }} />
          ))}
        </div>
        {selected && (
          <SidePanel catalog={catalog} e={selected} close={() => select(null)}
            cluster={servers.find((s) => s.nodes.length > 1 && s.nodes.some((n) => n.id === selected.instance))}
            showPath={(id) => setParam({ view: "host", host: id, sel: undefined })} />
        )}
      </div>}
      </div>
    </div>
  );
}

/** Server classes shown before "Show all". */
const CLASS_ROWS = 12;

function ServerBand({ s, selected, select, open, toggle }: { s: TopoServer; selected?: string; select: (id: string) => void; open: boolean; toggle: (on: boolean) => void }) {
  const [all, setAll] = useState(false);
  const failed = s.failedInstalls;
  const shown = all ? s.classes : s.classes.slice(0, CLASS_ROWS);
  return (
    <details className="topo-band" open={open} onToggle={(ev) => { const on = (ev.currentTarget as HTMLDetailsElement).open; if (on !== open) toggle(on); }}>
      <summary className="topo-band-head">
        <h2>{s.name}</h2>
        <span className="muted">
          {s.tier !== undefined ? `Tier ${s.tier}` : "Deployment server"}
          {s.nodes.length > 1 && <> · {s.nodes.length} nodes</>}
          {" · "}{plural(s.classes.length, "server class", "server classes")}
          {s.upstream && <> · takes apps from {s.upstream.id ? <Link to={searchPath({ instance: s.upstream.id })}>{s.upstream.name}</Link> : s.upstream.name}{s.relaysApps === false ? " (installs them, passes none on)" : ""}</>}
          {s.downstream.length > 0 && <> · passes apps to {s.downstream.map((d, i) => <span key={d.name}>{i ? ", " : ""}{d.id ? <Link to={searchPath({ instance: d.id })}>{d.name}</Link> : d.name}</span>)}</>}
          {" · "}{plural(s.clients.length, "client")}
          {s.silent.length > 0 && <span className="status-label status-warning"> · {s.silent.length} not phoning home</span>}
          {failed > 0 && <span className="status-label status-critical"> · {plural(failed, "failed install")}</span>}
        </span>
      </summary>
      {s.nodes.length > 1 && (
        <p className="small muted">Nodes serving the same server classes and apps: {s.nodes.map((n, i) => <span key={n.id}>{i ? ", " : ""}<Link to={searchPath({ instance: n.id })}>{n.name}</Link></span>)}. Their clients are counted together.</p>
      )}
      <div className="topo-grid">
        <div className="topo-col-head">Server classes</div>
        <div className="topo-col-head">Deployment apps</div>
        <div className="topo-col-head">Clients</div>
        <div className="topo-col-head">Sends to</div>
        {shown.map((c) => {
          const outputs = [...new Map(c.apps.flatMap((a) => a.outputs).map((o) => [o.id, o])).values()];
          // A client takes outputs.conf from any of its classes: when this class's apps have
          // none, show what its clients get through their other classes.
          const members = new Set(c.clients.map((x) => x.id));
          const viaOther = outputs.length || !members.size ? [] : s.classes
            .filter((o) => o !== c && o.clients.some((x) => members.has(x.id)))
            .flatMap((o) => o.apps.flatMap((a) => a.outputs).map((out) => ({ out, via: o.cls.name })))
            .filter((x, i, all) => all.findIndex((y) => y.out.id === x.out.id) === i);
          return (
            <div key={c.cls.id} className="topo-row">
              <Box e={c.cls} selected={selected} select={select} warn={c.clients.length === 0}>
                <strong>{c.cls.name}</strong>
                <span className="small muted">{filterSummary(c.cls)}</span>
                <span className="small">{plural(c.clients.length, "client")}{c.clients.length === 0 ? ": none match" : ""}</span>
                {c.clients.length === 0 && (() => {
                  // What no machine collects while the class matches none: its apps' inputs and their indexes.
                  // Apps another class with clients deploys still reach machines: their inputs are collected.
                  const reached = new Set(s.classes.filter((o) => o.clients.length).flatMap((o) => o.apps.map((a) => a.app.id)));
                  const inputs = [...new Map(c.apps.filter((a) => !reached.has(a.app.id) && !a.clients.length).flatMap((a) => a.inputs).map((i) => [i.id, i])).values()];
                  if (!inputs.length) return null;
                  const indexes = [...new Set(inputs.map((i) => prop<string>(i, "index") ?? "main"))].sort();
                  const names = inputs.map((i) => prop<string>(i, "stanza") ?? i.name);
                  return (
                    <span className="small status-label status-warning" title={names.join("\n")}>
                      Not collected: {names.slice(0, 2).join(", ")}{names.length > 2 ? ` and ${names.length - 2} more` : ""} (index {indexes.join(", ")})
                    </span>
                  );
                })()}
              </Box>
              <div className="topo-stack">
                {c.apps.length ? c.apps.map((a) => <AppBox key={a.app.id} a={a} selected={selected} select={select} />) : <span className="muted small">No apps</span>}
              </div>
              <div className="topo-stack">
                <div className={c.silent.length ? "topo-box topo-summary-box warn" : "topo-box topo-summary-box"}>
                  <strong>{plural(c.clients.length, "host")}</strong>
                  {c.silent.length > 0 && <span className="small status-label status-warning">{c.silent.length} not phoning home</span>}
                  {c.clients.slice(0, 4).map((h) => (
                    <button key={h.id} type="button" className={h.id === selected ? "link-btn small selected" : "link-btn small"} onClick={() => select(h.id)}>
                      {h.displayName ?? prop<string>(h, "hostname") ?? h.name}{prop<string>(h, "deploymentServerInstance") ? " (deployment server)" : ""}{isSilent(h) ? " ⚠" : ""}{failedApps(h).length ? " ✖" : ""}
                    </button>
                  ))}
                  {c.clients.length > 4 && <Link className="small" to={entityPath(c.cls.id)}>and {c.clients.length - 4} more</Link>}
                </div>
              </div>
              <div className="topo-stack">
                {outputs.length ? outputs.map((o) => (
                  <Box key={o.id} e={o} selected={selected} select={select}>
                    <strong>{o.displayName ?? o.name}</strong>
                    <span className="small muted">{(prop<string[]>(o, "servers") ?? []).join(", ") || "—"}</span>
                  </Box>
                )) : viaOther.length ? viaOther.map(({ out: o, via }) => (
                  <Box key={o.id} e={o} selected={selected} select={select}>
                    <strong>{o.displayName ?? o.name}</strong>
                    <span className="small muted">{(prop<string[]>(o, "servers") ?? []).join(", ") || "—"}</span>
                    <span className="small muted">through {via} (none in this class's apps)</span>
                  </Box>
                )) : <span className="muted small">{members.size ? "Not known (no outputs.conf in its clients' apps)" : "Nowhere: no client matches"}</span>}
              </div>
            </div>
          );
        })}
      </div>
      {s.classes.length > CLASS_ROWS && (
        <button type="button" className="link-btn topo-more" onClick={() => setAll(!all)}>
          {all ? `Show the first ${CLASS_ROWS}` : `Show all ${s.classes.length} server classes`}
        </button>
      )}
      {s.unserved.length > 0 && (
        <p className="small muted topo-unserved">
          Apps no server class deploys: {s.unserved.map((a, i) => <span key={a.id}>{i ? ", " : ""}<button type="button" className="link-btn" onClick={() => select(a.id)}>{a.displayName ?? a.name}</button></span>)}
        </p>
      )}
    </details>
  );
}

function AppBox({ a, selected, select }: { a: TopoApp; selected?: string; select: (id: string) => void }) {
  const version = prop<string>(a.app, "version");
  return (
    <Box e={a.app} selected={selected} select={select} warn={a.failed.length > 0}>
      <strong>{a.app.displayName ?? a.app.name}{version ? ` ${version}` : ""}</strong>
      <span className="small muted">
        {a.fromUpstream ? "from upstream" : "managed here"} · {plural(a.inputs.length, "input")}{a.clients.length ? ` · on ${plural(a.clients.length, "client")}` : ""}
      </span>
      {a.failed.length > 0 && <span className="small status-label status-critical">failed on {a.failed.length}</span>}
    </Box>
  );
}

function Box({ e, selected, select, warn, children }: { e: Entity; selected?: string; select: (id: string) => void; warn?: boolean; children: React.ReactNode }) {
  const cls = ["topo-box", e.id === selected ? "selected" : "", warn || e.health ? "warn" : ""].filter(Boolean).join(" ");
  return (
    <button type="button" className={cls} onClick={() => select(e.id)} aria-pressed={e.id === selected}>
      {children}
    </button>
  );
}

function filterSummary(cls: Entity): string {
  const w = prop<string[]>(cls, "whitelist") ?? [];
  const b = prop<string[]>(cls, "blacklist") ?? [];
  const parts = [w.length ? `allow ${w.slice(0, 2).join(", ")}${w.length > 2 ? "…" : ""}` : "", b.length ? `deny ${b.slice(0, 2).join(", ")}` : ""];
  return parts.filter(Boolean).join(" · ") || "no filter";
}

function SidePanel({ catalog, e, close, cluster, showPath }: { catalog: Catalog; e: Entity; close: () => void; cluster?: TopoServer; showPath: (id: string) => void }) {
  const related = (edge: string, dir: "from" | "to", type?: string) => [
    ...new Map(
      (dir === "from" ? catalog.edgesFrom(e.id).map((x) => x.type === edge && catalog.byId.get(x.to)) : catalog.edgesTo(e.id).map((x) => x.type === edge && catalog.byId.get(x.from)))
        .filter((x): x is Entity => !!x && (!type || x.type === type))
        .map((x) => [x.id, x]),
    ).values(),
  ];
  const list = (title: string, items: Entity[], detail?: (x: Entity) => string | undefined) =>
    items.length ? (
      <div className="topo-panel-list">
        <h3>{title} <span className="muted">({items.length})</span></h3>
        <ul>{items.slice(0, 25).map((x) => <li key={x.id}><Link to={entityPath(x.id)}>{x.displayName ?? x.name}</Link>{detail?.(x) ? <span className="muted small"> · {detail(x)}</span> : null}</li>)}</ul>
        {items.length > 25 && <p className="small muted">and {items.length - 25} more</p>}
      </div>
    ) : null;
  const failures = prop<Record<string, { reason?: string }>>(e, "appFailures");
  return (
    <aside className="topo-panel" aria-label="Details">
      <div className="topo-panel-head">
        <span className="type-badge">{typeLabel(e.type)}</span>
        <button type="button" className="link-btn" onClick={close} aria-label="Close details">Close</button>
      </div>
      <h2>{e.displayName ?? e.name}</h2>
      <p><Link to={entityPath(e.id)}>Open its page</Link></p>
      {cluster && (
        <p className="small muted">The copy on {cluster.nodes.find((n) => n.id === e.instance)?.name ?? e.instance}, one of the {cluster.nodes.length} cluster nodes; the topology counts all of them.</p>
      )}
      {e.health?.checks?.length ? <ul className="small">{e.health.checks.map((c, i) => <li key={i} className={`status-label status-${c.status}`}>{c.message}</li>)}</ul> : null}
      {e.type === "serverClass" && <>{list("Apps", related("deploys", "from", "deploymentApp"))}{list("Clients", related("memberOf", "to", "deploymentClient"))}</>}
      {e.type === "deploymentApp" && <>
        {list("Inputs", related("deploys", "from", "input"), (x) => [prop<string>(x, "index"), prop<string>(x, "sourcetype")].filter(Boolean).join(" → "))}
        {list("Sends to", related("deploys", "from", "outputGroup"), (x) => (prop<string[]>(x, "servers") ?? []).join(", "))}
        {list("Deployed by", related("deploys", "to", "serverClass"))}
        {list("On clients", related("deploys", "from", "deploymentClient"), (x) => (failedApps(x).includes(e.name) ? "failed to install" : undefined))}
      </>}
      {e.type === "deploymentClient" && <>
        <p><button type="button" className="link-btn" onClick={() => showPath(e.id)}>Show its path to the indexes</button></p>
        <p className="small">{[prop<string>(e, "machineType"), prop<string>(e, "splunkVersion") && `Splunk ${prop<string>(e, "splunkVersion")}`, prop<string>(e, "lastPhoneHome") && `last phoned home ${new Date(prop<string>(e, "lastPhoneHome")!).toLocaleString()}`].filter(Boolean).join(" · ")}</p>
        {list("Server classes", related("memberOf", "from", "serverClass"))}
        {failures && Object.keys(failures).length > 0 && (
          <div className="topo-panel-list"><h3>Failed installs</h3><ul>{Object.entries(failures).map(([app, f]) => <li key={app}>{app}{f?.reason ? <span className="muted small"> · {f.reason}</span> : null}</li>)}</ul></div>
        )}
      </>}
      {e.type === "outputGroup" && <>
        <p className="small">{(prop<string[]>(e, "servers") ?? []).join(", ")}</p>
        {list("Inputs sending here", related("feeds", "to", "input"))}
      </>}
    </aside>
  );
}
