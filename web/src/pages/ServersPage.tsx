import { memo, useCallback, useDeferredValue, useMemo, useState } from "react";
import { byLabel } from "../lib/alpha";
import { NoMatches } from "../components/NoMatches";
import { DataTable, type Column } from "../components/DataTable";
import { StatTile, StatTiles } from "../components/StatTile";
import { useCatalog } from "../lib/CatalogContext";
import { downloadCsvRows } from "../lib/health";
import { plural } from "../lib/labels";
import {
  ageText, byHealth, eventsSeen, isStale, licencePct, licencePool, kbText, roleCounts, servers, versionCounts, versionMismatches, type ServerRow,
} from "../lib/servers";
import { jumpTo } from "../lib/motion";
import { useUrlState } from "../lib/urlState";
import { HEALTH_LABEL, HealthLabel, RoleTags, ServerPanel, when } from "./ServerPanel";
import { Titled } from "../components/Titled";
import { Link } from "react-router-dom";
import {
  cloudStacks, PRODUCT_LABEL, SUPPORT_LABEL, supportAsOf, supportOf, supportTable, supportText, supportWarningDays, versionStates, type Support, type SupportState,
} from "../lib/supportLifecycle";
import { fleetFlags } from "../lib/fleetHygiene";
import "./ServersPage.css";

/** A Docker container id as a server name. */
const HEX_ID = /^[0-9a-f]{12}$/;

/** Role chips shown before "More roles". */
const TOP_ROLES = 5;

/** An empty cell: a dash in the table, left out of a phone card. */
const EMPTY = <span className="cell-empty"><span aria-hidden="true">—</span><span className="visually-hidden">none</span></span>;
const orEmpty = (v: number | string | undefined) => (v === undefined || v === "" ? EMPTY : typeof v === "number" ? v.toLocaleString() : v);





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
  // Kept the same between renders, so the server panel works its groups out once per server.
  const stackName = useCallback((id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id, [catalog]);
  const stacks = useMemo(() => [...new Set(all.flatMap((r) => r.stacks))].sort(), [all]);
  // Splunk's support dates for each server's release (the build's table, else the shipped one).
  const table = useMemo(() => supportTable(catalog), [catalog]);
  const warnDays = useMemo(() => supportWarningDays(catalog), [catalog]);
  const supportByKey = useMemo(() => {
    const cloud = cloudStacks(catalog);
    const m = new Map<string, Support>();
    const asOf = supportAsOf(catalog);
    for (const r of all) { const s = supportOf(r, table, asOf, warnDays, cloud); if (s) m.set(r.key, s); }
    return m;
  }, [all, catalog, table, warnDays]);
  const supportCounts = useMemo(() => {
    let past = 0, soon = 0;
    for (const s of supportByKey.values()) { if (s.state === "past") past++; else if (s.state === "soon") soon++; }
    return { past, soon };
  }, [supportByKey]);
  const versionSupport = useMemo(() => versionStates(all, (r) => supportByKey.get(r.key)), [all, supportByKey]);
  // Fleet hygiene (deployment servers built here): how many flags the Deployment page's Fleet tab lists.
  const fleet = useMemo(() => fleetFlags(catalog), [catalog]);

  const q = (params.get("q") ?? "").trim().toLowerCase();
  const role = params.get("role") ?? "";
  const version = params.get("version") ?? "";
  const stack = params.get("stack") ?? "";
  const health = params.get("health") ?? "";
  const seen = params.get("seen") ?? "";
  const support = params.get("support") ?? "";
  // With tens of thousands of servers the list follows the filters a moment later, so typing and
  // clicking stay quick: the controls show the new value at once, the table when it is ready.
  const filters = useDeferredValue(useMemo(() => ({ q, role, version, stack, health, seen, support }), [q, role, version, stack, health, seen, support]));
  // Each server's text for Find, lower-cased once, and which servers are stale (dates parsed once).
  const findText = useMemo(() => all.map((r) => [r.name, r.ip, r.os, ...r.roles, ...r.serverClasses].filter(Boolean).join("\n").toLowerCase()), [all]);
  const staleKeys = useMemo(() => new Set(all.filter((r) => isStale(r, builtAt)).map((r) => r.key)), [all, builtAt]);
  const rows = useMemo(() => {
    const f = filters;
    return all.filter(
      (r, i) =>
        (!f.q || findText[i].includes(f.q)) &&
        (!f.role || r.roles.includes(f.role)) &&
        (!f.version || r.version === f.version) &&
        (!f.stack || r.stacks.includes(f.stack)) &&
        (!f.health || (f.health === "problems" ? r.health === "critical" || r.health === "warning"
          // A server with no finding has no health set by the build: it is OK too.
          : f.health === "ok" ? !r.health || r.health === "ok" : r.health === f.health)) &&
        (f.seen !== "stale" || staleKeys.has(r.key)) &&
        (!f.support || supportMatches(supportByKey.get(r.key)?.state, f.support)),
    );
  }, [all, filters, findText, staleKeys, supportByKey]);
  const updating = filters.q !== q || filters.role !== role || filters.version !== version || filters.stack !== stack || filters.health !== health || filters.seen !== seen || filters.support !== support;
  const selKey = params.get("sel");
  const selected = useMemo(() => all.find((r) => r.key === selKey), [all, selKey]);
  const problems = useMemo(() => all.filter((r) => r.health === "critical" || r.health === "warning").length, [all]);
  // The tile takes the colour of the worst finding among them: red when any is critical.
  const anyCritical = useMemo(() => all.some((r) => r.health === "critical"), [all]);
  const stale = staleKeys.size;
  const filterCount = [q, role, version, stack, health, seen, support].filter(Boolean).length;
  const [filtersOpen, setFiltersOpen] = useState(false);

  // Which columns show: those with a value in a row shown, unless the reader chose otherwise.
  const [chosen, setChosen] = useState<Record<string, boolean>>({});
  const pickVersion = useCallback((v: string) => setParam({ version: v === version ? null : v }), [setParam, version]);
  const select = (r: ServerRow) => setParam({ sel: r.key, grp: null, sec: null });
  const columns: ServerColumn[] = [
    {
      id: "name", fixed: true, label: "Server", value: (r) => r.name,
      render: (r) => (
        <>
          <button type="button" className="link-btn server-name" data-server={r.key} aria-current={r.key === selected?.key ? "true" : undefined} onClick={() => select(r)}>
            {r.name}
          </button>
          {/* A container's server name (a 12-digit hex id) says little: the stacks built on it beside it. */}
          {HEX_ID.test(r.name) && r.built.length > 0 && <div className="muted small">{r.built.map((i) => stackName(i.id)).join(", ")}</div>}
        </>
      ),
    },
    { id: "health", label: "Health", value: (r) => (r.health ? HEALTH_LABEL[r.health] : ""), render: (r) => <HealthLabel row={r} /> },
    { id: "roles", label: "Roles", value: (r) => r.roles.join(", "), render: (r) => <RoleTags roles={r.roles} /> },
    { id: "version", label: "Version", value: (r) => r.version ?? "", render: (r) => !r.version ? EMPTY : <>{r.version}{r.otherVersions.length > 0 && <span className="muted" title={`Also reported: ${r.otherVersions.join(", ")}`}> *</span>}</> },
    { id: "support", label: "Support ends", title: `Splunk's end of support for the release it runs (support table as of ${table.asOf ?? "unknown"})`,
      value: (r) => supportByKey.get(r.key)?.ends ?? "",
      render: (r) => {
        const s = supportByKey.get(r.key);
        if (!s?.ends) return EMPTY;
        const title = `${PRODUCT_LABEL[s.product]} ${s.release}: ${SUPPORT_LABEL[s.state].toLowerCase()}`;
        return s.state === "past" ? <Titled className="status-label status-critical nowrap" title={title}>{supportText(s)}</Titled>
          : s.state === "soon" ? <Titled className="status-label status-warning nowrap" title={title}>{supportText(s)}</Titled>
          : <Titled className="nowrap" title={title}>{s.ends}</Titled>;
      } },
    { id: "os", label: "OS", value: (r) => r.os ?? "", render: (r) => orEmpty(r.os) },
    { id: "lastSeen", label: "Last seen", value: (r) => r.lastSeen ?? "", render: (r) => r.lastSeen ? (
      isStale(r, builtAt)
        ? <Titled className="status-label status-warning nowrap" title={`${when(r.lastSeen)}: not seen in the 24 hours before the build`}>{ageText(r.lastSeen, builtAt)}</Titled>
        : <Titled className="nowrap" title={when(r.lastSeen)}>{ageText(r.lastSeen, builtAt)}</Titled>
    ) : EMPTY },
    { id: "received", label: "Received (24 h)", value: (r) => r.kbReceived24h, render: (r) => (r.kbReceived24h === undefined ? EMPTY : <span className="nowrap">{kbText(r.kbReceived24h)}</span>), className: "num" },
    { id: "events", label: "Events seen", value: (r) => eventsSeen(r), render: (r) => orEmpty(eventsSeen(r)), className: "num" },
    { id: "licence", label: "License used", value: (r) => licencePct(r), render: (r) => {
      const pct = licencePct(r);
      if (pct === undefined) return EMPTY;
      const pool = licencePool(r);
      return <span title={pool ? "The whole license pool's use today, as this stack's license manager reports it" : undefined}>
        <span className={pct >= 90 ? "status-label status-warning" : undefined}>{pct}%</span>{pool && <span className="muted small"> pool</span>}
      </span>;
    }, className: "num" },
    { id: "stacks", label: "Stacks", value: (r) => r.stacks.map(stackName).join(", "), render: (r) => r.stacks.length === 1 ? <span className="nowrap">{stackName(r.stacks[0])}</span> : <span title={r.stacks.map(stackName).join(", ")}>{plural(r.stacks.length, "stack")}</span> },
    { id: "cpu", label: "CPU cores", value: (r) => r.cpuCores, render: (r) => orEmpty(r.cpuCores), className: "num" },
    { id: "memory", label: "Memory GB", value: (r) => (r.memoryMB ? Math.round(r.memoryMB / 1024) : undefined), render: (r) => orEmpty(r.memoryMB ? Math.round(r.memoryMB / 1024) : undefined), className: "num" },
    { id: "cluster", label: "Cluster", value: (r) => [r.clusterLabel, r.site].filter(Boolean).join(" / "), render: (r) => orEmpty([r.clusterLabel, r.site].filter(Boolean).join(" / ")) },
    { id: "state", label: "State", value: (r) => r.states.join("; "), render: (r) => (r.states.length ? <ul className="plain-list servers-states">{r.states.map((x) => <li key={x}>{x}</li>)}</ul> : EMPTY), className: "servers-state" },
    { id: "indexes", label: "Sends into", title: "Indexes its data goes into (not the indexes stored on it)", value: (r) => r.indexes.length || undefined, render: (r) => orEmpty(r.indexes.length || undefined), className: "num" },
    { id: "classes", label: "Server classes", value: (r) => r.serverClasses.join(", "), render: (r) => orEmpty(r.serverClasses.join(", ")) },
    { id: "inputs", label: "Inputs", value: (r) => r.inputCount, render: (r) => orEmpty(r.inputCount), className: "num" },
    { id: "hecTokens", label: "HEC tokens", value: (r) => r.hecTokenCount, render: (r) => orEmpty(r.hecTokenCount), className: "num" },
    { id: "apps", label: "Deployed apps", title: "Apps a deployment server sends it (installed apps are in its panel)", value: (r) => r.apps.length || undefined, render: (r) => orEmpty(r.apps.length || undefined), className: "num" },
    { id: "ip", label: "IP", value: (r) => r.ip ?? "", render: (r) => orEmpty(r.ip) },
  ];
  // Columns with a value in a row shown: worked out once per list, not on every render (a column
  // empty everywhere is a pass over every row).
  const filled = useMemo(() => new Set(columns.filter((c) => rows.some((r) => { const v = c.value(r); return v !== undefined && v !== null && v !== ""; })).map((c) => c.id)),
    // The columns' values depend only on the row, the stack names and the build time.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [rows, stackName, builtAt]);
  const hasValue = (c: ServerColumn) => filled.has(c.id);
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
      <p className="lede servers-intro">One row per machine, with all its roles. Select a server for everything known of it.</p>
      <details className="servers-sources small">
        <summary>Where servers come from</summary>
        <p className="muted">
          The stacks built (roles from Splunk&apos;s server info), the servers they reach (search peers, indexer cluster,
          search head cluster and license peers, from the <em>Splunk servers</em> build part: roles, version, CPU, memory
          and state), forwarders seen sending, deployment clients, Stream forwarders, hosts that are one of these
          machines, Edge Processors and Splunk Cloud stacks. Roles of one machine are joined by name, as the build links
          them (<em>same machine</em>).
        </p>
      </details>

      <StatTiles label="Servers at a glance" className="servers-tiles">
        <StatTile value={all.length.toLocaleString()} label="servers" onClick={() => setParam({ health: null, seen: null, role: null, version: null, stack: null, q: null, support: null })} active={!filterCount} />
        <StatTile value={problems.toLocaleString()} label="with findings" severity={anyCritical ? "critical" : problems ? "warning" : undefined}
          onClick={() => setParam({ health: health === "problems" ? null : "problems" })} active={health === "problems"} />
        <StatTile value={stale.toLocaleString()} label="not seen in 24 h" note="before the last build" severity={stale ? "warning" : undefined}
          onClick={() => setParam({ seen: seen === "stale" ? null : "stale" })} active={seen === "stale"} />
        <StatTile value={versions.length.toLocaleString()} label={versions.length === 1 ? "version in use" : "versions in use"}
          note={mismatches.length ? plural(mismatches.length, "mismatch", "mismatches") : undefined} severity={mismatches.length ? "warning" : undefined}
          onClick={() => jumpTo(document.getElementById("server-versions"))} />
        {supportByKey.size > 0 && (
          <StatTile value={supportCounts.past.toLocaleString()} label="out of support"
            note={`${supportCounts.soon.toLocaleString()} more within ${warnDays} days`}
            severity={supportCounts.past ? "critical" : supportCounts.soon ? "warning" : undefined}
            title={`Splunk's support dates as of ${table.asOf ?? "unknown"}${table.origin === "override" ? " (this site's own table)" : ""}`}
            onClick={() => setParam({ support: support === "problems" ? null : "problems" })} active={support === "problems"} />
        )}
        {fleet.total > 0 && (
          <StatTile value={fleet.total.toLocaleString()} label="fleet hygiene flags" to="/deployment?view=fleet"
            note={[fleet.emptyClasses.length && plural(fleet.emptyClasses.length, "empty server class", "empty server classes"), fleet.unclassed.length && `${fleet.unclassed.length} in no class`, fleet.dualManaged.length && `${fleet.dualManaged.length} on two servers`, fleet.unmanaged.length && `${fleet.unmanaged.length} unmanaged`, fleet.overloaded.length && plural(fleet.overloaded.length, "overloaded deployment server")].filter(Boolean).join(", ")}
            severity={fleet.emptyClasses.length || fleet.overloaded.length ? "warning" : undefined} />
        )}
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
              {byLabel(moreRoles, ([r]) => r).map(([r, n]) => <option key={r} value={r}>{r} ({n})</option>)}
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
                {byLabel(stacks, stackName).map((s) => <option key={s} value={s}>{stackName(s)}</option>)}
              </select>
            </label>
          )}
          {supportByKey.size > 0 && (
            <label className="filter-fit">Support
              <select value={support} onChange={(e) => setParam({ support: e.target.value })}>
                <option value="">Any</option>
                <option value="problems">Out of support, or within {warnDays} days</option>
                <option value="past">Out of support</option>
                <option value="soon">Ends within {warnDays} days</option>
                <option value="unknown">Release not in the table</option>
              </select>
            </label>
          )}
          <label className="filter-fit">Health
            <select value={health} onChange={(e) => setParam({ health: e.target.value })}>
              <option value="">All servers</option>
              <option value="problems">Critical or warning</option>
              <option value="critical">Critical</option>
              <option value="warning">Warning</option>
              <option value="ok">OK (no findings)</option>
            </select>
          </label>
        </div>
      </div>

      <section className="servers-list">
        <div className="servers-list-head">
          <span className="visually-hidden" role="status">{rows.length === all.length ? `All ${all.length} servers shown` : `${rows.length} of ${all.length} servers shown`}</span>
          <h2 aria-busy={updating || undefined} className={updating ? "is-updating" : undefined}>{rows.length === all.length ? "All servers" : "Servers shown"} <span className="muted">({rows.length.toLocaleString()}{rows.length === all.length ? "" : ` of ${all.length.toLocaleString()}`})</span></h2>
          <span className="servers-list-tools">
          <details className="columns-menu" onKeyDown={(e) => {
            // Escape closes the popover and puts focus back on its button, as the graph's Download does.
            const d = e.currentTarget;
            if (e.key === "Escape" && d.open) { e.stopPropagation(); d.open = false; d.querySelector("summary")?.focus(); }
          }}>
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
        <p className="muted small servers-scroll-hint">The table scrolls sideways for more columns; the name stays in view.</p>
        <DataTable rows={rows} rowKey={(r) => r.key} limit={300} label="Servers" scroll sortParam="sort"
          className="mini-table servers-table" rowClassName={(r) => (r.key === selected?.key ? "row-selected" : undefined)}
          empty={<NoMatches noun="server" onClear={() => setParam({ health: null, seen: null, role: null, version: null, stack: null, q: null, support: null })} />}
          columns={tableColumns} />
      </section>

      <VersionChart versions={versions} all={all} active={version} mismatches={mismatches} stackName={stackName}
        onPick={pickVersion} support={versionSupport} asOf={table.asOf} override={table.origin === "override"} warnDays={warnDays} />

      {selected && (
        <ServerPanel row={selected} all={all} compareWith={all.find((r) => r.key === params.get("cmp") && r.key !== selected.key)}
          ctx={{ catalog, stackName, builtAt }} maximised={params.get("panel") === "max"}
          group={params.get("grp") ?? undefined} section={params.get("sec") ?? undefined}
          onMaximise={(on) => setParam({ panel: on ? "max" : null })} onCompare={(key) => setParam({ cmp: key })}
          onClose={() => setParam({ sel: null, panel: null, cmp: null, grp: null, sec: null })} />
      )}
    </div>
  );
}

/** The support filter: one state, or "problems" (out of support or ending soon). */
function supportMatches(state: SupportState | undefined, want: string): boolean {
  if (want === "problems") return state === "past" || state === "soon";
  return state === want;
}

const SUPPORT_WORD: Partial<Record<SupportState, string>> = { past: "out of support", soon: "support ends soon" };

const VersionChart = memo(function VersionChart({ versions, all, active, mismatches, stackName, onPick, support, asOf, override, warnDays }: {
  versions: [string, number][]; all: ServerRow[]; active: string;
  mismatches: ReturnType<typeof versionMismatches>; stackName: (id: string) => string; onPick: (v: string) => void;
  support: Map<string, SupportState>; asOf?: string; override?: boolean; warnDays: number;
}) {
  // The roles on each version, in one pass over the servers.
  const rolesOf = useMemo(() => {
    const m = new Map<string, Set<string>>();
    for (const r of all) if (r.version) { let s = m.get(r.version); if (!s) m.set(r.version, (s = new Set())); for (const x of r.roles) s.add(x); }
    return m;
  }, [all]);
  if (!versions.length) return null;
  const max = Math.max(...versions.map(([, n]) => n));
  return (
    <section id="server-versions" className="server-versions">
      <h2>Versions</h2>
      <ul className="version-bars" aria-label="Servers per version">
        {versions.map(([v, n]) => {
          const vRoles = [...(rolesOf.get(v) ?? [])].join(", ");
          return (
            <li key={v}>
              <button type="button" className={`version-bar${v === active ? " active" : ""}`} aria-pressed={v === active} title={vRoles} onClick={() => onPick(v)}>
                <span className="version-name">{v}</span>
                <span className="version-track" aria-hidden="true"><span className={`version-fill${support.get(v) ? ` support-${support.get(v)}` : ""}`} style={{ width: `${(n / max) * 100}%` }} /></span>
                <span className="version-count">{plural(n, "server")}</span>
                <span className="version-roles muted">{SUPPORT_WORD[support.get(v)!] && <span className={`status-label status-${support.get(v) === "past" ? "critical" : "warning"}`}>{SUPPORT_WORD[support.get(v)!]}</span>}{SUPPORT_WORD[support.get(v)!] && vRoles ? " · " : ""}{vRoles}</span>
              </button>
            </li>
          );
        })}
      </ul>
      {support.size > 0 && (
        <p className="muted small version-support-key">
          Bars by Splunk&apos;s support: <span className="version-key support-past" aria-hidden="true" /> out of support,{" "}
          <span className="version-key support-soon" aria-hidden="true" /> support ends within {warnDays} days,{" "}
          <span className="version-key support-ok" aria-hidden="true" /> supported; plain: a release the table does not list. Support table as of {asOf ?? "unknown"}
          {override ? " (this site's own)" : ""}: <Link to="/help#support-lifecycle">where the dates come from</Link>. Splunk Cloud stacks are left out (Splunk upgrades them).
        </p>
      )}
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
});
