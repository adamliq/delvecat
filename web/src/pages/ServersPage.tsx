import { Fragment, useMemo, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { DataTable } from "../components/DataTable";
import { useCatalog } from "../lib/CatalogContext";
import { plural, typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { roleCounts, servers, versionCounts, type ServerRow } from "../lib/servers";
import { useUrlState } from "../lib/urlState";
import { CHECK_TITLES } from "../lib/findings";

const HEALTH_LABEL: Record<string, string> = { critical: "Critical", warning: "Warning", ok: "OK" };

const tone = (s: string) => (s === "ok" ? "good" : s);

function when(iso: string | undefined): string {
  if (!iso) return "";
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : new Date(t).toISOString().slice(0, 16).replace("T", " ");
}

/** Every Splunk server in the catalog, one row per machine with all its roles. */
export function ServersPage() {
  const { catalog } = useCatalog();
  const [params, setParam] = useUrlState();
  const all = useMemo(() => servers(catalog), [catalog]);
  const roles = useMemo(() => roleCounts(all), [all]);
  const versions = useMemo(() => versionCounts(all), [all]);
  const stackName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const stacks = useMemo(() => [...new Set(all.flatMap((r) => r.stacks))].sort(), [all]);

  const q = (params.get("q") ?? "").trim().toLowerCase();
  const role = params.get("role") ?? "";
  const version = params.get("version") ?? "";
  const stack = params.get("stack") ?? "";
  const health = params.get("health") ?? "";
  const rows = useMemo(
    () =>
      all.filter(
        (r) =>
          (!q || [r.name, r.ip, r.os, ...r.roles, ...r.serverClasses].some((v) => v?.toLowerCase().includes(q))) &&
          (!role || r.roles.includes(role)) &&
          (!version || r.version === version) &&
          (!stack || r.stacks.includes(stack)) &&
          (!health || (health === "problems" ? r.health === "critical" || r.health === "warning" : r.health === health)),
      ),
    [all, q, role, version, stack, health],
  );
  const selected = all.find((r) => r.key === params.get("sel"));
  const problems = all.filter((r) => r.health === "critical" || r.health === "warning").length;

  if (!all.length) {
    return (
      <div className="page servers-page">
        <h1>Servers</h1>
        <p className="muted">
          No Splunk server in this catalog yet. Servers come from the stacks built, forwarders seen sending (the
          Forwarders part), deployment clients (build on a deployment server), Stream forwarders, Edge Processors and
          Splunk Cloud stacks.
        </p>
      </div>
    );
  }

  return (
    <div className="page servers-page">
      <h1>Servers</h1>
      <p className="muted small">
        Every Splunk server the catalog knows of, one row per machine with all its roles: the stacks built (roles from
        Splunk&apos;s server info), the servers they reach (search peers, indexer cluster, search head cluster and licence
        peers, from the <em>Splunk servers</em> build part: roles, version, CPU, memory and state), forwarders seen
        sending, deployment clients, Stream forwarders, hosts that are one of these machines, Edge Processors and Splunk
        Cloud stacks. Roles of one machine are joined by name, as the build links them (<em>same machine</em>). Select a
        server for everything known of it.
      </p>

      <div className="chips" role="group" aria-label="Roles">
        <button type="button" className={`btn btn-small${!role ? " btn-selected" : ""}`} aria-pressed={!role} onClick={() => setParam({ role: null })}>
          All <span className="muted">({all.length.toLocaleString()})</span>
        </button>
        {roles.map(([r, n]) => (
          <button key={r} type="button" className={`btn btn-small${r === role ? " btn-selected" : ""}`} aria-pressed={r === role} onClick={() => setParam({ role: r === role ? null : r })}>
            {r} <span className="muted">({n.toLocaleString()})</span>
          </button>
        ))}
        {problems > 0 && (
          <button type="button" className={`btn btn-small chip-warn${health === "problems" ? " btn-selected" : ""}`} aria-pressed={health === "problems"} onClick={() => setParam({ health: health === "problems" ? null : "problems" })}>
            {plural(problems, "server")} with findings
          </button>
        )}
      </div>

      <div className="filters">
        <label>Find{" "}
          <input type="search" value={params.get("q") ?? ""} placeholder="Name, IP, OS, role or server class" onChange={(e) => setParam({ q: e.target.value })} />
        </label>
        <label>Version{" "}
          <select value={version} onChange={(e) => setParam({ version: e.target.value })}>
            <option value="">All versions</option>
            {versions.map(([v, n]) => <option key={v} value={v}>{v} ({n})</option>)}
          </select>
        </label>
        {stacks.length > 1 && (
          <label>Stack{" "}
            <select value={stack} onChange={(e) => setParam({ stack: e.target.value })}>
              <option value="">All stacks</option>
              {stacks.map((s) => <option key={s} value={s}>{stackName(s)}</option>)}
            </select>
          </label>
        )}
        <label>Health{" "}
          <select value={health} onChange={(e) => setParam({ health: e.target.value })}>
            <option value="">Any</option>
            <option value="problems">Critical or warning</option>
            <option value="critical">Critical</option>
            <option value="warning">Warning</option>
            <option value="ok">OK</option>
          </select>
        </label>
      </div>

      {selected && <ServerDetail row={selected} stackName={stackName} onClose={() => setParam({ sel: null })} />}

      <section>
        <h2>{rows.length === all.length ? "All servers" : "Servers shown"} <span className="muted">({rows.length.toLocaleString()})</span></h2>
        <DataTable rows={rows} rowKey={(r) => r.key} csvName="delvecat-servers.csv" limit={300} label="Servers"
          empty="No server matches these filters."
          columns={[
            { label: "Server", value: (r) => r.name, render: (r) => <button type="button" className="link-btn" onClick={() => setParam({ sel: r.key })}>{r.name}</button> },
            { label: "Roles", value: (r) => r.roles.join(", ") },
            { label: "Version", value: (r) => r.version ?? "", render: (r) => <>{r.version}{r.otherVersions.length > 0 && <span className="muted" title={`Also reported: ${r.otherVersions.join(", ")}`}> *</span>}</> },
            { label: "OS", value: (r) => r.os ?? "" },
            { label: "CPU cores", value: (r) => r.cpuCores, className: "num" },
            { label: "Memory GB", value: (r) => (r.memoryMB ? Math.round(r.memoryMB / 1024) : undefined), className: "num" },
            { label: "Cluster", value: (r) => [r.clusterLabel, r.site].filter(Boolean).join(" / ") },
            { label: "State", value: (r) => r.states.join("; ") },
            { label: "IP", value: (r) => r.ip ?? "", csvOnly: true },
            { label: "Stacks", value: (r) => r.stacks.map(stackName).join(", ") },
            { label: "Last seen", value: (r) => r.lastSeen ?? "", render: (r) => when(r.lastSeen) },
            { label: "KB in 24 h", value: (r) => r.kbReceived24h, className: "num" },
            { label: "Indexes", value: (r) => r.indexes.length || undefined, className: "num" },
            { label: "Server classes", value: (r) => r.serverClasses.join(", ") },
            { label: "Apps", value: (r) => r.apps.length || undefined, className: "num" },
            { label: "Health", value: (r) => (r.health ? HEALTH_LABEL[r.health] : ""), render: (r) => r.health ? <span className={`status-label status-${tone(r.health)}`}>{HEALTH_LABEL[r.health]}{r.checks.length ? ` (${r.checks.length})` : ""}</span> : null },
          ]} />
      </section>

      <section>
        <h2>Versions</h2>
        <div className="table-wrap">
          <table className="mini-table">
            <thead><tr><th>Version</th><th className="num">Servers</th><th>Roles</th></tr></thead>
            <tbody>
              {versions.map(([v, n]) => (
                <tr key={v}>
                  <td><button type="button" className="link-btn" onClick={() => setParam({ version: v })}>{v}</button></td>
                  <td className="num">{n}</td>
                  <td>{[...new Set(all.filter((r) => r.version === v).flatMap((r) => r.roles))].join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function ServerDetail({ row, stackName, onClose }: { row: ServerRow; stackName: (id: string) => string; onClose: () => void }) {
  const facts: [string, ReactNode][] = [
    ["Roles", row.roles.join(", ")],
    ["Version", [row.version, ...row.otherVersions].filter(Boolean).join(", ")],
    ["OS", row.os],
    ["IP address", row.ip],
    ["CPU cores", row.cpuCores?.toLocaleString()],
    ["Memory", row.memoryMB ? `${(row.memoryMB / 1024).toFixed(1)} GB` : undefined],
    ["CPU and memory in use", row.cpuUsedPct !== undefined || row.memUsedPct !== undefined ? [row.cpuUsedPct !== undefined ? `CPU ${row.cpuUsedPct}%` : "", row.memUsedPct !== undefined ? `memory ${row.memUsedPct}%` : ""].filter(Boolean).join(", ") : undefined],
    ["Indexer cluster", [row.clusterLabel, row.site ? `site ${row.site}` : ""].filter(Boolean).join(", ")],
    ["As other servers see it", row.states.join("; ")],
    ["splunkd health", row.splunkdHealth],
    ["Indexes what it forwards", row.indexAndForward],
    ["Running since", when(row.startedAt)],
    ["Stacks built here", row.built.map((i) => stackName(i.id)).join(", ")],
    ["Known to stacks", row.stacks.map(stackName).join(", ")],
    ["Managed by", row.managedBy.map(stackName).join(", ")],
    ["Last seen", when(row.lastSeen)],
    ["Received in the last 24 h", row.kbReceived24h !== undefined ? `${row.kbReceived24h.toLocaleString()} KB` : undefined],
    ["Sends to indexes", row.indexes.join(", ")],
    ["Streams sent (inventory window)", row.streams.length ? `${row.streams.join(", ")}${row.streamEvents !== undefined ? ` (${row.streamEvents.toLocaleString()} events)` : ""}` : undefined],
    ["Sourcetypes sent", row.sourcetypeCount?.toLocaleString()],
    ["Server classes", row.serverClasses.join(", ")],
    ["Deployed apps", row.apps.join(", ")],
  ];
  return (
    <section className="card server-detail" aria-label={`Server ${row.name}`}>
      <div className="server-detail-head">
        <h2>{row.name}</h2>
        <button type="button" className="btn btn-small" onClick={onClose}>Close</button>
      </div>
      <dl className="facts">
        {facts.filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => (
          <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>
        ))}
      </dl>
      <h3>In the catalog</h3>
      <ul className="plain-list">
        {row.objects.map((e) => (
          <li key={e.id}><Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link> <span className="muted">({typeLabel(e.type)}{e.instance ? `, ${stackName(e.instance)}` : ""})</span></li>
        ))}
      </ul>
      <h3>Findings</h3>
      {row.checks.length ? (
        <ul className="plain-list">
          {row.checks.map((c, i) => (
            <li key={i}>
              <span className={`status-label status-${tone(c.status)}`}>{HEALTH_LABEL[c.status] ?? c.status}</span>{" "}
              <strong>{CHECK_TITLES[c.check] ?? c.check}</strong>: {c.message}{" "}
              <span className="muted">(on <Link to={entityPath(c.on.id)}>{typeLabel(c.on.type)}</Link>)</span>
            </li>
          ))}
        </ul>
      ) : <p className="muted">None.</p>}
    </section>
  );
}
