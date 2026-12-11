import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Entity } from "../generated/catalog";
import { Link } from "react-router-dom";
import { DataTable, type Column } from "../components/DataTable";
import { hecFacts, hecStatusText, type HecInfo } from "../components/HecSummary";
import { Sparkline } from "../components/Sparkline";
import { StatTile, StatTiles } from "../components/StatTile";
import { useCatalog } from "../lib/CatalogContext";
import { downloadCsvRows, seriesOfDays } from "../lib/health";
import { plural, typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import {
  ageText, byHealth, eventsSeen, hecTokens, INPUT_KINDS, inputKindLabel, serverInputs, type ServerInput, isStale, licencePct, serverFacts, kbText, objectsByType, roleCounts, servers, versionCounts, versionMismatches, type ServerRow,
} from "../lib/servers";
import { useUrlState } from "../lib/urlState";
import { CHECK_TITLES } from "../lib/findings";

const HEALTH_LABEL: Record<string, string> = { critical: "Critical", warning: "Warning", ok: "OK" };
/** Role chips shown before "More roles". */
const TOP_ROLES = 5;
/** Role tags shown in a table cell before "+N". */
const CELL_ROLES = 2;

/** An empty cell: a dash in the table, left out of a phone card. */
const EMPTY = <span className="cell-empty" aria-label="none">—</span>;
const orEmpty = (v: number | string | undefined) => (v === undefined || v === "" ? EMPTY : typeof v === "number" ? v.toLocaleString() : v);

const tone = (s: string) => (s === "ok" ? "good" : s);

function when(iso: string | undefined): string {
  if (!iso) return "";
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : new Date(t).toISOString().slice(0, 16).replace("T", " ");
}

function HealthLabel({ row }: { row: ServerRow }) {
  if (!row.health) return null;
  return <span className={`status-label status-${tone(row.health)}`}>{HEALTH_LABEL[row.health]}{row.checks.length ? ` (${row.checks.length})` : ""}</span>;
}

function RoleTags({ roles }: { roles: string[] }) {
  const shown = roles.slice(0, CELL_ROLES), rest = roles.slice(CELL_ROLES);
  return (
    <span className="role-tags">
      {shown.map((r) => <span key={r} className="role-tag">{r}</span>)}
      {rest.length > 0 && <span className="role-tag role-more" title={rest.join(", ")} aria-label={`and ${rest.join(", ")}`}>+{rest.length}</span>}
    </span>
  );
}

interface ServerColumn extends Column<ServerRow> {
  id: string;
  /** Always shown (the server's name). */
  fixed?: boolean;
}

/** Every Splunk server in the catalog, one row per machine with all its roles. */
export function ServersPage() {
  const { catalog } = useCatalog();
  const [params, setParam] = useUrlState();
  const all = useMemo(() => byHealth(servers(catalog)), [catalog]);
  const roles = useMemo(() => roleCounts(all), [all]);
  const versions = useMemo(() => versionCounts(all), [all]);
  const mismatches = useMemo(() => versionMismatches(all), [all]);
  const builtAt = catalog.bundle.generatedAt;
  const stackName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const stacks = useMemo(() => [...new Set(all.flatMap((r) => r.stacks))].sort(), [all]);

  const q = (params.get("q") ?? "").trim().toLowerCase();
  const role = params.get("role") ?? "";
  const version = params.get("version") ?? "";
  const stack = params.get("stack") ?? "";
  const health = params.get("health") ?? "";
  const seen = params.get("seen") ?? "";
  const rows = useMemo(
    () =>
      all.filter(
        (r) =>
          (!q || [r.name, r.ip, r.os, ...r.roles, ...r.serverClasses].some((v) => v?.toLowerCase().includes(q))) &&
          (!role || r.roles.includes(role)) &&
          (!version || r.version === version) &&
          (!stack || r.stacks.includes(stack)) &&
          (!health || (health === "problems" ? r.health === "critical" || r.health === "warning" : r.health === health)) &&
          (seen !== "stale" || isStale(r, builtAt)),
      ),
    [all, q, role, version, stack, health, seen, builtAt],
  );
  const selected = all.find((r) => r.key === params.get("sel"));
  const problems = all.filter((r) => r.health === "critical" || r.health === "warning").length;
  const stale = all.filter((r) => isStale(r, builtAt)).length;
  const filterCount = [q, role, version, stack, health, seen].filter(Boolean).length;
  const [filtersOpen, setFiltersOpen] = useState(false);

  // Which columns show: those with a value in a row shown, unless the reader chose otherwise.
  const [chosen, setChosen] = useState<Record<string, boolean>>({});
  const select = (r: ServerRow) => setParam({ sel: r.key });
  const columns: ServerColumn[] = [
    {
      id: "name", fixed: true, label: "Server", value: (r) => r.name,
      render: (r) => (
        <button type="button" className="link-btn server-name" data-server={r.key} aria-current={r.key === selected?.key ? "true" : undefined} onClick={() => select(r)}>
          {r.name}
        </button>
      ),
    },
    { id: "health", label: "Health", value: (r) => (r.health ? HEALTH_LABEL[r.health] : ""), render: (r) => <HealthLabel row={r} /> },
    { id: "roles", label: "Roles", value: (r) => r.roles.join(", "), render: (r) => <RoleTags roles={r.roles} /> },
    { id: "version", label: "Version", value: (r) => r.version ?? "", render: (r) => !r.version ? EMPTY : <>{r.version}{r.otherVersions.length > 0 && <span className="muted" title={`Also reported: ${r.otherVersions.join(", ")}`}> *</span>}</> },
    { id: "os", label: "OS", value: (r) => r.os ?? "", render: (r) => orEmpty(r.os) },
    { id: "lastSeen", label: "Last seen", value: (r) => r.lastSeen ?? "", render: (r) => r.lastSeen ? (
      isStale(r, builtAt)
        ? <span className="status-label status-warning nowrap" title={`${when(r.lastSeen)}: not seen in the 24 hours before the build`}>{ageText(r.lastSeen, builtAt)}</span>
        : <span className="nowrap" title={when(r.lastSeen)}>{ageText(r.lastSeen, builtAt)}</span>
    ) : EMPTY },
    { id: "received", label: "Received (24 h)", value: (r) => r.kbReceived24h, render: (r) => (r.kbReceived24h === undefined ? EMPTY : <span className="nowrap">{kbText(r.kbReceived24h)}</span>), className: "num" },
    { id: "events", label: "Events seen", value: (r) => eventsSeen(r), render: (r) => orEmpty(eventsSeen(r)), className: "num" },
    { id: "licence", label: "Licence used", value: (r) => licencePct(r), render: (r) => {
      const pct = licencePct(r);
      return pct === undefined ? EMPTY : <span className={pct >= 90 ? "status-label status-warning" : undefined}>{pct}%</span>;
    }, className: "num" },
    { id: "stacks", label: "Stacks", value: (r) => r.stacks.map(stackName).join(", "), render: (r) => r.stacks.length === 1 ? <span className="nowrap">{stackName(r.stacks[0])}</span> : <span title={r.stacks.map(stackName).join(", ")}>{plural(r.stacks.length, "stack")}</span> },
    { id: "cpu", label: "CPU cores", value: (r) => r.cpuCores, render: (r) => orEmpty(r.cpuCores), className: "num" },
    { id: "memory", label: "Memory GB", value: (r) => (r.memoryMB ? Math.round(r.memoryMB / 1024) : undefined), render: (r) => orEmpty(r.memoryMB ? Math.round(r.memoryMB / 1024) : undefined), className: "num" },
    { id: "cluster", label: "Cluster", value: (r) => [r.clusterLabel, r.site].filter(Boolean).join(" / "), render: (r) => orEmpty([r.clusterLabel, r.site].filter(Boolean).join(" / ")) },
    { id: "state", label: "State", value: (r) => r.states.join("; "), render: (r) => orEmpty(r.states.join("; ")) },
    { id: "indexes", label: "Indexes", value: (r) => r.indexes.length || undefined, render: (r) => orEmpty(r.indexes.length || undefined), className: "num" },
    { id: "classes", label: "Server classes", value: (r) => r.serverClasses.join(", "), render: (r) => orEmpty(r.serverClasses.join(", ")) },
    { id: "apps", label: "Apps", value: (r) => r.apps.length || undefined, render: (r) => orEmpty(r.apps.length || undefined), className: "num" },
    { id: "ip", label: "IP", value: (r) => r.ip ?? "", render: (r) => orEmpty(r.ip) },
  ];
  const hasValue = (c: ServerColumn) => rows.some((r) => { const v = c.value(r); return v !== undefined && v !== null && v !== ""; });
  const visible = (c: ServerColumn) => c.fixed || (chosen[c.id] ?? (c.id !== "ip" && hasValue(c)));
  // Hidden columns still go to the CSV.
  const tableColumns = columns.map((c) => (visible(c) ? c : { ...c, csvOnly: true }));
  const hidden = columns.filter((c) => !c.fixed && !visible(c)).length;

  const topRoles = [...roles].sort((a, b) => b[1] - a[1]).slice(0, TOP_ROLES).map(([r]) => r);
  const moreRoles = roles.filter(([r]) => !topRoles.includes(r));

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
    <div className={`page servers-page${selected ? " has-server-panel" : ""}`}>
      <h1>Servers</h1>
      <p className="muted servers-intro">One row per machine, with all its roles. Select a server for everything known of it.</p>
      <details className="servers-sources small">
        <summary>Where servers come from</summary>
        <p className="muted">
          The stacks built (roles from Splunk&apos;s server info), the servers they reach (search peers, indexer cluster,
          search head cluster and licence peers, from the <em>Splunk servers</em> build part: roles, version, CPU, memory
          and state), forwarders seen sending, deployment clients, Stream forwarders, hosts that are one of these
          machines, Edge Processors and Splunk Cloud stacks. Roles of one machine are joined by name, as the build links
          them (<em>same machine</em>).
        </p>
      </details>

      <StatTiles label="Servers at a glance" className="servers-tiles">
        <StatTile value={all.length.toLocaleString()} label="Servers" onClick={() => setParam({ health: null, seen: null, role: null, version: null, stack: null, q: null })} active={!filterCount} />
        <StatTile value={problems.toLocaleString()} label="With findings" severity={problems ? "warning" : undefined}
          onClick={() => setParam({ health: health === "problems" ? null : "problems" })} active={health === "problems"} />
        <StatTile value={stale.toLocaleString()} label="Not seen in 24 h" note="before the last build" severity={stale ? "warning" : undefined}
          onClick={() => setParam({ seen: seen === "stale" ? null : "stale" })} active={seen === "stale"} />
        <StatTile value={versions.length.toLocaleString()} label={versions.length === 1 ? "Version in use" : "Versions in use"}
          note={mismatches.length ? plural(mismatches.length, "mismatch", "mismatches") : undefined} severity={mismatches.length ? "warning" : undefined}
          onClick={() => document.getElementById("server-versions")?.scrollIntoView({ behavior: "smooth", block: "start" })} />
      </StatTiles>

      <button type="button" className="btn btn-small servers-filter-toggle" aria-expanded={filtersOpen} aria-controls="server-filters" onClick={() => setFiltersOpen(!filtersOpen)}>
        Filters{filterCount ? ` (${filterCount})` : ""}
      </button>
      <div id="server-filters" className={`servers-filters${filtersOpen ? " open" : ""}`}>
        <div className="chips" role="group" aria-label="Roles">
          <button type="button" className={`btn btn-small${!role ? " btn-selected" : ""}`} aria-pressed={!role} onClick={() => setParam({ role: null })}>
            All roles
          </button>
          {roles.filter(([r]) => topRoles.includes(r)).map(([r, n]) => (
            <button key={r} type="button" className={`btn btn-small${r === role ? " btn-selected" : ""}`} aria-pressed={r === role} onClick={() => setParam({ role: r === role ? null : r })}>
              {r} <span className="muted">({n.toLocaleString()})</span>
            </button>
          ))}
          {moreRoles.length > 0 && (
            <select className={`more-roles${moreRoles.some(([r]) => r === role) ? " btn-selected" : ""}`} aria-label="More roles"
              value={moreRoles.some(([r]) => r === role) ? role : ""} onChange={(e) => setParam({ role: e.target.value || null })}>
              <option value="">More roles…</option>
              {moreRoles.map(([r, n]) => <option key={r} value={r}>{r} ({n})</option>)}
            </select>
          )}
        </div>
        <div className="filters">
          <label>Find
            <input type="search" value={params.get("q") ?? ""} placeholder="Name, IP, OS, role or server class" onChange={(e) => setParam({ q: e.target.value })} />
          </label>
          <label className="filter-fit">Version
            <select value={version} onChange={(e) => setParam({ version: e.target.value })}>
              <option value="">All versions</option>
              {versions.map(([v, n]) => <option key={v} value={v}>{v} ({n})</option>)}
            </select>
          </label>
          {stacks.length > 1 && (
            <label className="filter-fit">Stack
              <select value={stack} onChange={(e) => setParam({ stack: e.target.value })}>
                <option value="">All stacks</option>
                {stacks.map((s) => <option key={s} value={s}>{stackName(s)}</option>)}
              </select>
            </label>
          )}
          <label className="filter-fit">Health
            <select value={health} onChange={(e) => setParam({ health: e.target.value })}>
              <option value="">Any</option>
              <option value="problems">Critical or warning</option>
              <option value="critical">Critical</option>
              <option value="warning">Warning</option>
              <option value="ok">OK</option>
            </select>
          </label>
        </div>
      </div>

      <section className="servers-list">
        <div className="servers-list-head">
          <h2>{rows.length === all.length ? "All servers" : "Servers shown"} <span className="muted">({rows.length.toLocaleString()}{rows.length === all.length ? "" : ` of ${all.length.toLocaleString()}`})</span></h2>
          <span className="servers-list-tools">
          <details className="columns-menu">
            <summary className="btn btn-small">Columns{hidden ? ` (${hidden} hidden)` : ""}</summary>
            <div className="columns-menu-list" role="group" aria-label="Columns shown">
              {columns.filter((c) => !c.fixed).map((c) => (
                <label key={c.id}>
                  <input type="checkbox" checked={visible(c)} onChange={(e) => setChosen({ ...chosen, [c.id]: e.target.checked })} />
                  {" "}{c.label}{!hasValue(c) && <span className="muted"> (empty)</span>}
                </label>
              ))}
              {Object.keys(chosen).length > 0 && <button type="button" className="btn btn-small" onClick={() => setChosen({})}>Reset</button>}
            </div>
          </details>
          <button type="button" className="btn btn-small" disabled={!rows.length}
            onClick={() => void downloadCsvRows("delvecat-servers.csv", columns.map((c) => c.label), rows, (r) => columns.map((c) => {
              const v = c.value(r);
              return typeof v === "boolean" ? (v ? "yes" : "no") : (v ?? undefined) as string | number | undefined;
            }))}>
            Download CSV
          </button>
          </span>
        </div>
        <DataTable rows={rows} rowKey={(r) => r.key} limit={300} label="Servers" scroll
          className="mini-table servers-table" rowClassName={(r) => (r.key === selected?.key ? "row-selected" : undefined)}
          empty={<p className="muted">No server matches these filters.</p>}
          columns={tableColumns} />
      </section>

      <VersionChart versions={versions} all={all} active={version} mismatches={mismatches} stackName={stackName}
        onPick={(v) => setParam({ version: v === version ? null : v })} />

      {selected && (
        <ServerDetail row={selected} tokens={hecTokens(catalog, selected)} inputs={serverInputs(catalog, selected)} stackName={stackName} builtAt={builtAt} maximised={params.get("panel") === "max"}
          onMaximise={(on) => setParam({ panel: on ? "max" : null })} onClose={() => setParam({ sel: null, panel: null })} />
      )}
    </div>
  );
}

function VersionChart({ versions, all, active, mismatches, stackName, onPick }: {
  versions: [string, number][]; all: ServerRow[]; active: string;
  mismatches: ReturnType<typeof versionMismatches>; stackName: (id: string) => string; onPick: (v: string) => void;
}) {
  if (!versions.length) return null;
  const max = Math.max(...versions.map(([, n]) => n));
  return (
    <section id="server-versions" className="server-versions">
      <h2>Versions</h2>
      <ul className="version-bars" aria-label="Servers per version">
        {versions.map(([v, n]) => {
          const vRoles = [...new Set(all.filter((r) => r.version === v).flatMap((r) => r.roles))].join(", ");
          return (
            <li key={v}>
              <button type="button" className={`version-bar${v === active ? " active" : ""}`} aria-pressed={v === active} title={vRoles} onClick={() => onPick(v)}>
                <span className="version-name">{v}</span>
                <span className="version-track" aria-hidden="true"><span className="version-fill" style={{ width: `${(n / max) * 100}%` }} /></span>
                <span className="version-count">{plural(n, "server")}</span>
                <span className="version-roles muted">{vRoles}</span>
              </button>
            </li>
          );
        })}
      </ul>
      {mismatches.length > 0 && (
        <ul className="plain-list version-mismatches">
          {mismatches.map((m, i) => (
            <li key={i}>
              <span className="status-label status-warning">! Warning</span> {stackName(m.stack)}: {m.message}
              <span className="muted"> ({m.servers.join(", ")})</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** HTTP Event Collector on a server a stack was built on: on or off, events a day, its
 * counters, and each token with what it received. */
function hecGroup(row: ServerRow, tokens: Entity[]): [string, ReactNode][] {
  const inst = row.built.find((i) => (i.properties as Record<string, unknown> | undefined)?.httpEventCollector);
  const h = (inst?.properties as Record<string, unknown> | undefined)?.httpEventCollector as HecInfo | undefined;
  if (!h && !tokens.length) return [];
  const facts: [string, ReactNode][] = [];
  if (h) {
    facts.push(["Status", h.enabled === false ? <span className="status-label status-critical">✕ off</span> : hecStatusText(h)]);
    const daily = seriesOfDays(h.daily, "events");
    if (daily) facts.push(["Events a day", <Sparkline series={daily} width={140} label="HEC events per day" />]);
    for (const [k, v] of hecFacts(h)) facts.push([k, v]);
    if (h.invalidTokenRequests && !h.totals?.authFailures) facts.push(["Invalid tokens", <span className="status-label status-warning">! {h.invalidTokenRequests.toLocaleString()} requests</span>]);
  }
  if (tokens.length) {
    const unused = tokens.filter((t) => t.usage?.unused).length, off = tokens.filter((t) => t.disabled).length;
    facts.push([`Tokens (${tokens.length})`, (
      <ul className="plain-list hec-token-list">
        {tokens.map((t) => {
          const u = (t.usage ?? {}) as Record<string, unknown>;
          const ev = typeof u.hecEvents === "number" ? u.hecEvents : undefined;
          const note = t.disabled ? "disabled" : t.usage?.unused ? "no events" : ev !== undefined ? `${ev.toLocaleString()} events` : undefined;
          return (
            <li key={t.id}>
              <HealthMark e={t} />
              <Link to={entityPath(t.id)}>{t.name.replace(/^http:\/\//, "")}</Link>
              {note && <span className="muted"> · {note}</span>}
            </li>
          );
        })}
      </ul>
    )]);
    if (unused || off) facts.push(["Not in use", [off && `${off} disabled`, unused && `${unused} with no events`].filter(Boolean).join(", ")]);
  }
  return facts;
}

/** A finding mark before an object's link: ! for a warning, ✕ for critical. */
function HealthMark({ e }: { e: Entity }) {
  if (!e.health || e.health.status === "ok") return null;
  return <><span className={`status-label status-${tone(e.health.status)}`} title={HEALTH_LABEL[e.health.status] ?? e.health.status}>{e.health.status === "critical" ? "✕" : "!"}</span>{" "}</>;
}

/** Every input on the server: a line per Splunk input kind and one for add-ons' modular inputs,
 * each linked; disabled ones say so, and inputs a deployment server sends say which app they come in. */
function inputsGroup(inputs: [string, ServerInput[]][], stackName: (id: string) => string): [string, ReactNode][] {
  const all = inputs.flatMap(([, xs]) => xs);
  if (!all.length) return [];
  const off = all.filter((x) => x.input.disabled).length;
  const builtIn = inputs.filter(([k]) => k in INPUT_KINDS);
  const modular = inputs.filter(([k]) => !(k in INPUT_KINDS)).flatMap(([k, xs]) => xs.map((x) => ({ ...x, scheme: k })));
  const list = (xs: (ServerInput & { scheme?: string })[]) => (
    <ul className="plain-list server-input-list">
      {xs.map(({ input: e, deploymentApp, scheme }) => (
        <li key={e.id}>
          <HealthMark e={e} />
          <Link to={entityPath(e.id)}>{(e.displayName ?? e.name).replace(/^[\w.-]+:\/\//, "")}</Link>
          {scheme && <span className="muted"> · {scheme}</span>}
          {e.disabled && <span className="muted"> · disabled</span>}
          {deploymentApp && <span className="muted"> · from {deploymentApp} ({stackName(e.instance ?? "")})</span>}
        </li>
      ))}
    </ul>
  );
  const facts: [string, ReactNode][] = [
    ["Inputs", `${all.length.toLocaleString()} (${plural(inputs.length, "kind")})${off ? `, ${off} disabled` : ""}`],
    ...builtIn.map(([kind, xs]): [string, ReactNode] => [`${inputKindLabel(kind)} (${xs.length})`, list(xs)]),
  ];
  if (modular.length) facts.push([`Modular inputs (${modular.length})`, list(modular)]);
  return facts;
}

function ServerDetail({ row, tokens, inputs, stackName, builtAt, maximised, onMaximise, onClose }: {
  row: ServerRow;
  /** HEC tokens of the stacks built here. */
  tokens: Entity[];
  /** Its inputs, by kind. */
  inputs: [string, ServerInput[]][];
  stackName: (id: string) => string; builtAt?: string;
  /** Over the whole page (the facts in columns), not a panel on the side. */
  maximised: boolean; onMaximise: (on: boolean) => void; onClose: () => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  // The panel takes focus when a server is chosen; Escape closes it and focus goes back to
  // the server's name in the table.
  useEffect(() => { heading.current?.focus(); }, [row.key]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  });
  const close = () => {
    onClose();
    requestAnimationFrame(() => document.querySelector<HTMLElement>(`[data-server="${CSS.escape(row.key)}"]`)?.focus());
  };
  const base: [string, [string, ReactNode][]][] = [
    ["Identity", [
      ["Roles", row.roles.join(", ")],
      ["Version", [row.version, ...row.otherVersions].filter(Boolean).join(", ")],
      ["OS", row.os],
      ["IP address", row.ip],
      ["Stacks built here", row.built.map((i) => stackName(i.id)).join(", ")],
    ]],
    ["Resources", [
      ["CPU cores", row.cpuCores?.toLocaleString()],
      ["Memory", row.memoryMB ? `${(row.memoryMB / 1024).toFixed(1)} GB` : undefined],
      ["In use", row.cpuUsedPct !== undefined || row.memUsedPct !== undefined ? [row.cpuUsedPct !== undefined ? `CPU ${row.cpuUsedPct}%` : "", row.memUsedPct !== undefined ? `memory ${row.memUsedPct}%` : ""].filter(Boolean).join(", ") : undefined],
      ["Indexer cluster", [row.clusterLabel, row.site ? `site ${row.site}` : ""].filter(Boolean).join(", ")],
      ["splunkd health", row.splunkdHealth],
      ["Running since", when(row.startedAt)],
    ]],
    ["Data", [
      ["Received (24 h)", kbText(row.kbReceived24h)],
      ["Sends to indexes", row.indexes.join(", ")],
      ["Sourcetypes sent", row.sourcetypeCount?.toLocaleString()],
      ["Streams sent (inventory window)", row.streams.length ? `${row.streams.join(", ")}${row.streamEvents !== undefined ? ` (${row.streamEvents.toLocaleString()} events)` : ""}` : undefined],
      ["Indexes what it forwards", row.indexAndForward],
    ]],
    ["Deployment", [
      ["Managed by", row.managedBy.map(stackName).join(", ")],
      ["Server classes", row.serverClasses.join(", ")],
      ["Deployed apps", row.apps.join(", ")],
    ]],
    ["Seen by", [
      ["Stacks", row.stacks.map(stackName).join(", ")],
      ["As they see it", row.states.join("; ")],
      ["Last seen", row.lastSeen ? `${ageText(row.lastSeen, builtAt)} (${when(row.lastSeen)})` : undefined],
    ]],
  ];
  // The rest of what its objects say, added to the same groups (and Service, Licence).
  const extra: Record<string, [string, ReactNode][]> = { ...serverFacts(row), HEC: hecGroup(row, tokens), Inputs: inputsGroup(inputs, stackName) };
  const order = ["Identity", "Service", "Resources", "Licence", "Data", "Inputs", "HEC", "Deployment", "Seen by"];
  const groups: [string, [string, ReactNode][]][] = order.map((t) => [t, [...(base.find(([b]) => b === t)?.[1] ?? []), ...(extra[t] ?? [])]]);
  const main = row.objects.find((e) => e.type === "forwarder" || e.type === "splunkServer") ?? row.objects[0];
  return (
    <>
      {!maximised && <div className="server-panel-backdrop" aria-hidden="true" onClick={close} />}
      <aside className={`server-panel${maximised ? " server-panel-max" : ""}`} aria-labelledby="server-panel-title">
        <div className="server-panel-head">
          <h2 id="server-panel-title" ref={heading} tabIndex={-1}>{row.name}</h2>
          <span className="server-panel-actions">
            <button type="button" className="btn btn-small server-panel-maximise" aria-pressed={maximised}
              title={maximised ? "Back to a panel beside the list" : "Show over the whole page"} onClick={() => onMaximise(!maximised)}>
              <span aria-hidden="true">{maximised ? "⤡ " : "⤢ "}</span>{maximised ? "Restore" : "Maximise"}
            </button>
            <button type="button" className="btn btn-small" onClick={close} aria-label={`Close ${row.name}`}>Close</button>
          </span>
        </div>
        <p className="server-panel-sub">
          <HealthLabel row={row} /> <RoleTags roles={row.roles} />
        </p>
        <p className="server-panel-links small">
          {main && <Link to={`${entityPath(main.id)}?tab=lineage`}>Open lineage</Link>}
          {row.checks.length > 0 && <> · <Link to={`/findings?q=${encodeURIComponent(row.name)}`}>Show its findings</Link></>}
        </p>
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
        <div className="server-panel-groups">
        {groups.map(([title, facts]) => {
          const shown = facts.filter(([, v]) => v !== undefined && v !== "");
          if (!shown.length) return null;
          return (
            <div key={title}>
              <h3>{title}</h3>
              <dl className="facts">
                {shown.map(([k, v]) => <div key={k} className="fact-pair"><dt>{k}</dt><dd>{v}</dd></div>)}
              </dl>
            </div>
          );
        })}
        </div>
        <h3>In the catalog</h3>
        <ul className="plain-list">
          {objectsByType(row.objects).map((g) => (
            <li key={g.type}>
              <Link to={entityPath(g.first.id)}>{typeLabel(g.type)}</Link>
              {g.instances.length > 0 && <span className="muted"> · {g.instances.length === 1 ? stackName(g.instances[0]) : <span title={g.instances.map(stackName).join(", ")}>{plural(g.instances.length, "stack")}</span>}</span>}
            </li>
          ))}
        </ul>
      </aside>
    </>
  );
}
