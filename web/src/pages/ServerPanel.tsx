/**
 * One server, beside the Servers list or over the whole page: its findings, then a group of
 * facts per subject (identity, data, inputs, HEC, searches, apps, access...), each one that
 * can be folded and jumped to; downloaded as JSON or CSV; or set beside another server.
 */
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { hecFacts, hecStatusText, type HecInfo } from "../components/HecSummary";
import { Sparkline } from "../components/Sparkline";
import type { Catalog } from "../lib/catalog";
import { CHECK_TITLES } from "../lib/findings";
import { downloadText, seriesOfDays, toCsv } from "../lib/health";
import { plural, typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import {
  accessStats, appStats, appUpdateText, deploymentServing, exposure, indexStats, licenceDaily, outputText, outputsOf,
  HEAVY_SECS, searchStats, sendersTo, serverChanges, summaries,
} from "../lib/serverDetail";
import {
  ageText, hecTokens, INPUT_KINDS, inputKindLabel, kbText, num, objectsByType, props, serverFacts, serverInputs, str,
  type ServerInput, type ServerRow,
} from "../lib/servers";

export const HEALTH_LABEL: Record<string, string> = { critical: "Critical", warning: "Warning", ok: "OK" };
export const tone = (s: string) => (s === "ok" ? "good" : s);
/** Role tags shown before "+N". */
const CELL_ROLES = 2;

export function when(iso: string | undefined): string {
  if (!iso) return "";
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : new Date(t).toISOString().slice(0, 16).replace("T", " ");
}

export function HealthLabel({ row }: { row: ServerRow }) {
  if (!row.health) return null;
  return <span className={`status-label status-${tone(row.health)}`}>{HEALTH_LABEL[row.health]}{row.checks.length ? ` (${row.checks.length})` : ""}</span>;
}

export function RoleTags({ roles }: { roles: string[] }) {
  const shown = roles.slice(0, CELL_ROLES), rest = roles.slice(CELL_ROLES);
  return (
    <span className="role-tags">
      {shown.map((r) => <span key={r} className="role-tag">{r}</span>)}
      {rest.length > 0 && <span className="role-tag role-more" title={rest.join(", ")} aria-label={`and ${rest.join(", ")}`}>+{rest.length}</span>}
    </span>
  );
}

/** A finding mark before an object's link: ! for a warning, ✕ for critical. */
function HealthMark({ e }: { e: Entity }) {
  if (!e.health || e.health.status === "ok") return null;
  return <><span className={`status-label status-${tone(e.health.status)}`} title={HEALTH_LABEL[e.health.status] ?? e.health.status}>{e.health.status === "critical" ? "✕" : "!"}</span>{" "}</>;
}

/** One fact: its label, what the page shows, and the same as plain text (for downloads and comparing). */
export interface Fact { label: string; node: ReactNode; text: string; /** Takes the group's whole width, its label above (a table). */ wide?: boolean }
export type Group = [title: string, facts: Fact[]];

const fact = (label: string, v: string | number | undefined | null): Fact | undefined =>
  v === undefined || v === null || v === "" ? undefined : { label, node: typeof v === "number" ? v.toLocaleString() : v, text: typeof v === "number" ? String(v) : v };
const rich = (label: string, node: ReactNode, text: string): Fact => ({ label, node, text });
const facts = (...xs: (Fact | undefined | false)[]): Fact[] => xs.filter((x): x is Fact => !!x);
const nameOf = (e: Entity) => e.displayName ?? e.name;
const mb = (n: number) => (n > 0 && n < 0.1 ? "< 0.1 MB" : n >= 1024 ? `${(n / 1024).toFixed(1)} GB` : `${n.toLocaleString(undefined, { maximumFractionDigits: 1 })} MB`);

/** Linked objects, one a line, each with its finding mark and a note. */
function Links({ items, note, max = 12 }: { items: Entity[]; note?: (e: Entity) => ReactNode; max?: number }) {
  const shown = items.slice(0, max);
  return (
    <ul className="plain-list server-link-list">
      {shown.map((e) => (
        <li key={e.id}><HealthMark e={e} /><Link to={entityPath(e.id)}>{nameOf(e)}</Link>{note && <span className="muted">{note(e)}</span>}</li>
      ))}
      {items.length > max && <li className="muted">and {items.length - max} more</li>}
    </ul>
  );
}
const linksText = (items: Entity[]) => items.map(nameOf).join(", ");

/** The panel's sections and the groups in each, in the order it shows them. */
export const SECTIONS: [section: string, groups: string[]][] = [
  ["Overview", ["Identity", "Service", "Resources", "Licence"]],
  ["Data", ["Data", "Data flow", "Indexes", "Inputs", "HEC"]],
  ["Workload", ["Searches", "Apps", "Data models and summaries"]],
  ["Security", ["Access", "Exposure"]],
  ["Management", ["Deployment", "Deployment server", "Changes since the last build", "Seen by"]],
];
/** The groups, in the order the panel shows them. */
export const GROUP_ORDER = SECTIONS.flatMap(([, gs]) => gs);

export interface Ctx { catalog: Catalog; stackName: (id: string) => string; builtAt?: string }

/** Every group of facts about a server, in the panel's order. Empty groups are left out. */
export function serverGroups(row: ServerRow, { catalog, stackName, builtAt }: Ctx): Group[] {
  const extra = serverFacts(row);
  const more = (title: string) => (extra[title] ?? []).map(([label, v]) => fact(label, v));
  const groups: Group[] = [
    ["Identity", facts(
      fact("Roles", row.roles.join(", ")),
      fact("Version", [row.version, ...row.otherVersions].filter(Boolean).join(", ")),
      fact("OS", row.os),
      fact("IP address", row.ip),
      fact("Stacks built here", row.built.map((i) => stackName(i.id)).join(", ")),
      ...more("Identity"),
    )],
    ["Service", facts(...more("Service"))],
    ["Resources", facts(
      fact("CPU cores", row.cpuCores),
      fact("Memory", row.memoryMB ? `${(row.memoryMB / 1024).toFixed(1)} GB` : undefined),
      fact("In use", [row.cpuUsedPct !== undefined ? `CPU ${row.cpuUsedPct}%` : "", row.memUsedPct !== undefined ? `memory ${row.memUsedPct}%` : ""].filter(Boolean).join(", ")),
      fact("Indexer cluster", [row.clusterLabel, row.site ? `site ${row.site}` : ""].filter(Boolean).join(", ")),
      fact("splunkd health", row.splunkdHealth),
      fact("Running since", when(row.startedAt)),
      ...more("Resources"),
    )],
    ["Licence", licenceGroup(row, more("Licence"))],
    ["Data", facts(
      fact("Received (24 h)", kbText(row.kbReceived24h)),
      fact("Forwards into indexes", row.indexes.join(", ")),
      fact("Sourcetypes sent", row.sourcetypeCount),
      fact("Streams sent (inventory window)", row.streams.length ? `${row.streams.join(", ")}${row.streamEvents !== undefined ? ` (${row.streamEvents.toLocaleString()} events)` : ""}` : undefined),
      fact("Indexes what it forwards", row.indexAndForward),
      ...more("Data"),
    )],
    ["Data flow", flowGroup(catalog, row)],
    ["Indexes", indexesGroup(catalog, row)],
    ["Inputs", inputsGroup(serverInputs(catalog, row), stackName)],
    ["HEC", hecGroup(row, hecTokens(catalog, row))],
    ["Searches", searchesGroup(catalog, row)],
    ["Apps", appsGroup(catalog, row)],
    ["Data models and summaries", summariesGroup(catalog, row)],
    ["Access", accessGroup(catalog, row, builtAt)],
    ["Exposure", exposureGroup(catalog, row)],
    ["Deployment", facts(
      fact("Managed by", row.managedBy.map(stackName).join(", ")),
      fact("Server classes", row.serverClasses.join(", ")),
      fact("Deployed apps", row.apps.join(", ")),
      ...more("Deployment"),
    )],
    ["Deployment server", servingGroup(catalog, row)],
    ["Changes since the last build", changesGroup(catalog, row)],
    ["Seen by", facts(
      fact("Stacks", row.stacks.map(stackName).join(", ")),
      fact("As they see it", row.states.join("; ")),
      fact("Last seen", row.lastSeen ? `${ageText(row.lastSeen, builtAt)} (${when(row.lastSeen)})` : undefined),
    )],
  ];
  // Several stacks built on one machine can say the same thing: each fact once.
  return groups.map(([t, fs]): Group => {
    const seen = new Set<string>();
    return [t, fs.filter((f) => !seen.has(`${f.label}\u0000${f.text}`) && Boolean(seen.add(`${f.label}\u0000${f.text}`)))];
  }).filter(([, fs]) => fs.length > 0);
}

function licenceGroup(row: ServerRow, base: (Fact | undefined)[]): Fact[] {
  const out = facts(...base);
  const d = licenceDaily(row);
  if (d) {
    const avg = d.counts.reduce((a, b) => a + b, 0) / d.counts.length, max = Math.max(...d.counts);
    out.push(rich(`Used a day (${plural(d.counts.length, "day")})`, (
      <><Sparkline series={d} width={140} unit="MB" label="Licence used per day" /><span className="muted small server-spark-note">average {mb(avg)}, peak {mb(max)}</span></>
    ), `${d.counts.map((c) => Math.round(c)).join(" ")} MB (avg ${mb(avg)}, peak ${mb(max)})`));
  }
  return out;
}

function flowGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const from = sendersTo(catalog, row), to = outputsOf(catalog, row);
  const out: Fact[] = [];
  if (from.length) {
    out.push(rich(`Receives from (${from.length})`, (
      <ul className="plain-list server-link-list">
        {from.map((s) => (
          <li key={s.entity.id}><HealthMark e={s.entity} /><Link to={entityPath(s.entity.id)}>{nameOf(s.entity)}</Link>
            <span className="muted"> · {s.kind}{s.kbReceived24h !== undefined ? ` · ${kbText(s.kbReceived24h)} in 24 h` : ""}</span></li>
        ))}
      </ul>
    ), from.map((s) => `${nameOf(s.entity)}${s.kbReceived24h !== undefined ? ` (${kbText(s.kbReceived24h)})` : ""}`).join(", ")));
  }
  if (to.length) {
    out.push(rich(`Sends to (${to.length})`, (
      <ul className="plain-list server-link-list">
        {to.map((e) => <li key={e.id}><HealthMark e={e} /><Link to={entityPath(e.id)}>{nameOf(e)}</Link><span className="muted"> · {outputText(e)}</span></li>)}
      </ul>
    ), to.map((e) => `${nameOf(e)}: ${outputText(e)}`).join("; ")));
  }
  return out;
}

function indexesGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const stats = indexStats(catalog, row);
  if (!stats.length) return [];
  const size = stats.reduce((n, s) => n + (s.sizeMB ?? 0), 0), events = stats.reduce((n, s) => n + (s.events ?? 0), 0);
  const empty = stats.filter((s) => s.empty && !s.index.name.startsWith("_"));
  const top = stats.slice(0, 10);
  // A search head or forwarder knows of the stack's indexes; only an indexer holds them.
  const stores = row.roles.some((r) => r === "Indexer" || r === "Cluster peer");
  const table = (rows: typeof stats) => (
    <table className="mini-table server-index-table">
      <thead><tr><th>Index</th><th className="num">Size</th><th className="num">Events</th><th className="num col-retention">Retention</th><th className="num">Licence/day</th></tr></thead>
      <tbody>
        {rows.map((s) => (
          <tr key={s.index.id}>
            <td className="server-index-name"><HealthMark e={s.index} /><Link to={entityPath(s.index.id)}>{s.index.name}</Link></td>
            <td className="num">{s.sizeMB !== undefined ? mb(s.sizeMB) : "—"}</td>
            <td className="num">{s.events?.toLocaleString() ?? "—"}</td>
            <td className="num col-retention">{s.retentionDays !== undefined ? `${Math.round(s.retentionDays).toLocaleString()} d` : "—"}</td>
            <td className="num">{s.licenceMBPerDay !== undefined ? mb(s.licenceMBPerDay) : "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
  return facts(
    fact(stores ? "Stored here" : "Known to the stack", `${stats.length} (${mb(size)}, ${events.toLocaleString()} events)`),
    empty.length > 0 && rich("Receiving nothing", <Links items={empty.map((s) => s.index)} />, linksText(empty.map((s) => s.index))),
    { ...rich(stats.length > top.length ? "Largest" : "By size", (
      <>
        {table(top)}
        {stats.length > top.length && <details className="card-details"><summary>All {stats.length}</summary>{table(stats.slice(top.length))}</details>}
      </>
    ), stats.map((s) => `${s.index.name} ${s.sizeMB ?? "?"} MB ${s.events ?? "?"} events`).join("; ")), wide: true },
  );
}

/** Every input on the server: a line per Splunk input kind and one for add-ons' modular inputs,
 * each linked; disabled ones say so, and inputs a deployment server sends say which app they come in. */
function inputsGroup(inputs: [string, ServerInput[]][], stackName: (id: string) => string): Fact[] {
  const all = inputs.flatMap(([, xs]) => xs);
  if (!all.length) return [];
  const off = all.filter((x) => x.input.disabled).length;
  const builtIn = inputs.filter(([k]) => k in INPUT_KINDS);
  const modular = inputs.filter(([k]) => !(k in INPUT_KINDS)).flatMap(([k, xs]) => xs.map((x) => ({ ...x, scheme: k })));
  const shortName = (e: Entity) => nameOf(e).replace(/^[\w.-]+:\/\//, "");
  const list = (xs: (ServerInput & { scheme?: string })[]) => (
    <ul className="plain-list server-input-list">
      {xs.map(({ input: e, deploymentApp, scheme }) => (
        <li key={e.id}>
          <HealthMark e={e} />
          <Link to={entityPath(e.id)}>{shortName(e)}</Link>
          {scheme && <span className="muted"> · {scheme}</span>}
          {e.disabled && <span className="muted"> · disabled</span>}
          {deploymentApp && <span className="muted"> · from {deploymentApp} ({stackName(e.instance ?? "")})</span>}
        </li>
      ))}
    </ul>
  );
  const text = (xs: ServerInput[]) => xs.map((x) => `${shortName(x.input)}${x.input.disabled ? " (disabled)" : ""}`).join(", ");
  const out: Fact[] = [
    rich("Inputs", `${all.length.toLocaleString()} (${plural(inputs.length, "kind")})${off ? `, ${off} disabled` : ""}`, `${all.length} (${inputs.length} kinds), ${off} disabled`),
    ...builtIn.map(([kind, xs]) => rich(`${inputKindLabel(kind)} (${xs.length})`, list(xs), text(xs))),
  ];
  if (modular.length) out.push(rich(`Modular inputs (${modular.length})`, list(modular), text(modular)));
  return out;
}

/** HTTP Event Collector on a server a stack was built on: on or off, events a day, its
 * counters, and each token with what it received. */
function hecGroup(row: ServerRow, tokens: Entity[]): Fact[] {
  const inst = row.built.find((i) => (i.properties as Record<string, unknown> | undefined)?.httpEventCollector);
  const h = (inst?.properties as Record<string, unknown> | undefined)?.httpEventCollector as HecInfo | undefined;
  if (!h && !tokens.length) return [];
  const out: Fact[] = [];
  if (h) {
    out.push(rich("Status", h.enabled === false ? <span className="status-label status-critical">✕ off</span> : hecStatusText(h), hecStatusText(h)));
    const daily = seriesOfDays(h.daily, "events");
    if (daily) out.push(rich("Events a day", <Sparkline series={daily} width={140} label="HEC events per day" />, daily.counts.join(" ")));
    for (const [k, v] of hecFacts(h)) out.push(rich(k, v, v));
    if (h.invalidTokenRequests && !h.totals?.authFailures) {
      out.push(rich("Invalid tokens", <span className="status-label status-warning">! {h.invalidTokenRequests.toLocaleString()} requests</span>, `${h.invalidTokenRequests} requests`));
    }
  }
  if (tokens.length) {
    const unused = tokens.filter((t) => t.usage?.unused).length, off = tokens.filter((t) => t.disabled).length;
    const note = (t: Entity) => {
      const ev = num((t.usage as Record<string, unknown> | undefined)?.hecEvents);
      return t.disabled ? "disabled" : t.usage?.unused ? "no events" : ev !== undefined ? `${ev.toLocaleString()} events` : undefined;
    };
    out.push(rich(`Tokens (${tokens.length})`, (
      <ul className="plain-list hec-token-list">
        {tokens.map((t) => (
          <li key={t.id}><HealthMark e={t} /><Link to={entityPath(t.id)}>{t.name.replace(/^http:\/\//, "")}</Link>{note(t) && <span className="muted"> · {note(t)}</span>}</li>
        ))}
      </ul>
    ), tokens.map((t) => `${t.name.replace(/^http:\/\//, "")}${note(t) ? ` (${note(t)})` : ""}`).join(", ")));
    if (unused || off) out.push(fact("Not in use", [off && `${off} disabled`, unused && `${unused} with no events`].filter(Boolean).join(", "))!);
  }
  return out;
}

function searchesGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const s = searchStats(catalog, row);
  if (!s.scheduled.length && !s.correlation.length) return [];
  const window = s.window === "-24h" ? " (24 h)" : s.window ? ` (${s.window})` : "";
  return facts(
    fact("Scheduled searches", s.scheduled.length),
    fact("Correlation searches", s.correlation.length || undefined),
    s.runs > 0 && fact(`Scheduler${window}`, `${s.runs.toLocaleString()} runs, ${s.skipped.toLocaleString()} skipped, ${s.failed.toLocaleString()} failed`),
    s.attention.length > 0 && fact("By check", s.attention.map((a) => `${attentionLabel(a.reason)} ${a.searches.length}`).join(", ")),
    s.problems.length > 0 && rich(`Needing attention (${s.problems.length})`, <Links items={s.problems} max={8} />, linksText(s.problems)),
    s.heaviest.length > 0 && rich(`Heaviest (over ${HEAVY_SECS} s)`, <Links items={s.heaviest.map((h) => h.search)} note={(e) => ` · ${(s.heaviest.find((h) => h.search === e)!.secs).toFixed(1)} s`} />,
      s.heaviest.map((h) => `${nameOf(h.search)} ${h.secs.toFixed(1)} s`).join(", ")),
  );
}

const attentionLabel = (reason: string) =>
  reason === "skipped" ? "Skipped by the scheduler" : reason === "failed" ? "Failed" : CHECK_TITLES[reason] ?? reason;

function appsGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const a = appStats(catalog, row);
  if (!a.all.length) return [];
  return facts(
    fact("Apps", `${a.all.length}${a.disabled.length ? `, ${a.disabled.length} disabled` : ""}`),
    a.updates.length > 0 && rich(`Newer on Splunkbase (${a.updates.length})`, <Links items={a.updates} note={(e) => ` · ${appUpdateText(e)}`} />,
      a.updates.map((e) => `${nameOf(e)} ${appUpdateText(e)}`).join(", ")),
    a.incompatible.length > 0 && rich("Not for this Splunk version", <Links items={a.incompatible} />, linksText(a.incompatible)),
    a.disabled.length > 0 && rich("Disabled", <Links items={a.disabled} />, linksText(a.disabled)),
  );
}

function summariesGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const s = summaries(catalog, row);
  if (!s.models.length && !s.summaries.length) return [];
  const note = (e: Entity) => {
    const p = props(e), size = num(p.sizeMB), done = num(p.completePercent);
    return ` · ${[size !== undefined && mb(size), done !== undefined && `${Math.round(done)}% built`, p.suspended === true && "suspended"].filter(Boolean).join(", ")}`;
  };
  return facts(
    s.models.length > 0 && fact("Data models", `${s.models.length}${s.accelerated.length ? `, ${s.accelerated.length} accelerated` : ", none accelerated"}`),
    s.accelerated.length > 0 && rich("Accelerated", <Links items={s.accelerated} />, linksText(s.accelerated)),
    s.summaries.length > 0 && rich(`Acceleration summaries (${s.summaries.length}, ${mb(s.sizeMB)})`, <Links items={s.summaries} note={note} />,
      s.summaries.map((e) => `${nameOf(e)}${note(e)}`).join(", ")),
  );
}

function accessGroup(catalog: Catalog, row: ServerRow, builtAt?: string): Fact[] {
  const a = accessStats(catalog, row, builtAt);
  if (!a.method && !a.users.length && !a.roles.length && !a.tokens.length) return [];
  const expires = (e: Entity) => ` · expires ${str(props(e).expiresAt)?.slice(0, 10) ?? "?"}`;
  return facts(
    fact("Sign-in", [a.method, a.providers.length ? a.providers.join(", ") : ""].filter(Boolean).join(": ")),
    fact("Users", a.users.length || undefined),
    fact("Roles", a.roles.length || undefined),
    a.tokens.length > 0 && fact("Auth tokens", `${a.tokens.length}${a.neverExpire.length ? `, ${a.neverExpire.length} never expire` : ""}`),
    a.expiring.length > 0 && rich(`Expiring within 30 days (${a.expiring.length})`, <Links items={a.expiring} note={expires} />,
      a.expiring.map((e) => `${nameOf(e)}${expires(e)}`).join(", ")),
    a.neverExpire.length > 0 && rich("Never expire", <Links items={a.neverExpire} />, linksText(a.neverExpire)),
  );
}

function exposureGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const x = exposure(catalog, row);
  if (!x.restDefinitions.length && !x.webRules.length && !x.endpoints.length) return [];
  return facts(
    x.restDefinitions.length > 0 && rich(`Custom REST handlers (${x.restDefinitions.length})`, <Links items={x.restDefinitions} />, linksText(x.restDefinitions)),
    x.webRules.length > 0 && rich(`Splunk Web expose rules (${x.webRules.length})`, <Links items={x.webRules} />, linksText(x.webRules)),
    fact("REST endpoints called", x.endpoints.length || undefined),
    rich("More", <Link to="/rest-exposure">Open REST exposure</Link>, ""),
  );
}

function servingGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const d = deploymentServing(catalog, row);
  if (!d) return [];
  return facts(
    d.clients.length > 0 && rich(`Clients (${d.clients.length})`, <Links items={d.clients} />, linksText(d.clients)),
    d.serverClasses.length > 0 && rich(`Server classes (${d.serverClasses.length})`, <Links items={d.serverClasses} />, linksText(d.serverClasses)),
    d.apps.length > 0 && rich(`Apps it sends (${d.apps.length})`, <Links items={d.apps.map((a) => a.app)} note={(e) => ` · ${plural(d.apps.find((a) => a.app === e)!.clients, "client")}`} />,
      d.apps.map((a) => `${nameOf(a.app)} (${a.clients} clients)`).join(", ")),
  );
}

function changesGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const c = serverChanges(catalog.bundle.changes, row);
  if (!c) return [];
  const resolve = (ids: string[]) => ids.map((id) => catalog.byId.get(id)).filter((e): e is Entity => !!e);
  const added = resolve(c.added), modified = resolve(c.modified);
  const total = c.added.length + c.modified.length + c.removed.length;
  return facts(
    fact("Since", `${when(c.since)}${total ? "" : ": nothing changed"}`),
    added.length > 0 && rich(`Added (${c.added.length})`, <Links items={added} max={8} note={(e) => ` · ${typeLabel(e.type)}`} />, linksText(added)),
    modified.length > 0 && rich(`Changed (${c.modified.length})`, <Links items={modified} max={8} note={(e) => ` · ${typeLabel(e.type)}`} />, linksText(modified)),
    c.removed.length > 0 && fact(`Removed (${c.removed.length})`, c.removed.slice(0, 8).map((r) => `${r.name} (${typeLabel(r.type as Entity["type"])})`).join(", ") + (c.removed.length > 8 ? ", …" : "")),
    total > 0 && rich("More", <Link to="/changes">Open Changes</Link>, ""),
  );
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-");
const groupId = (title: string) => `server-group-${slug(title)}`;
const sectionId = (name: string) => `server-section-${slug(name)}`;

/** A count at the top of the panel and the group it opens. */
export interface Glance { label: string; value: number; group: string; tone?: "warning" | "critical" }

/** The server at a glance: what it has the most of, each leading to its group. Zeroes are left out. */
export function serverGlance(row: ServerRow, { catalog, builtAt }: Ctx): Glance[] {
  const s = searchStats(catalog, row);
  const expiring = accessStats(catalog, row, builtAt).expiring.length;
  const worst = row.checks.some((c) => c.status === "critical") ? "critical" : "warning";
  const xs: (Glance | false)[] = [
    row.checks.length > 0 && { label: row.checks.length === 1 ? "finding" : "findings", value: row.checks.length, group: "Findings", tone: worst },
    { label: "indexes", value: indexStats(catalog, row).length, group: "Indexes" },
    { label: "inputs", value: row.inputCount ?? 0, group: "Inputs" },
    { label: "HEC tokens", value: row.hecTokenCount ?? 0, group: "HEC" },
    { label: "searches", value: s.scheduled.length + s.correlation.length, group: "Searches" },
    { label: "apps", value: appStats(catalog, row).all.length, group: "Apps" },
    expiring > 0 && { label: expiring === 1 ? "token expiring" : "tokens expiring", value: expiring, group: "Access", tone: "warning" },
  ];
  return xs.filter((x): x is Glance => !!x && x.value > 0);
}

/** The server as plain text: its groups' facts, as JSON or CSV rows. The JSON says which
 * build it comes from, so a file kept for later still says when it was true. */
export function serverExport(row: ServerRow, groups: Group[], ctx?: Pick<Ctx, "builtAt" | "stackName">) {
  return {
    json: JSON.stringify({
      generator: "Licoryx Delvecat", schema: "delvecat-server/1",
      builtAt: ctx?.builtAt, stacks: row.stacks.map((id) => ctx?.stackName(id) ?? id),
      name: row.name, roles: row.roles, version: row.version, health: row.health,
      findings: row.checks.map((c) => ({ check: c.check, status: c.status, message: c.message, on: c.on.id })),
      groups: Object.fromEntries(groups.map(([t, fs]) => [t, Object.fromEntries(fs.filter((f) => f.text).map((f) => [f.label, f.text]))])),
      objects: row.objects.map((e) => e.id),
    }, null, 2),
    csv: toCsv([["Group", "Fact", "Value"], ...groups.flatMap(([t, fs]) => fs.filter((f) => f.text).map((f) => [t, f.label, f.text]))]),
  };
}

const fileName = (row: ServerRow, ext: string) => `delvecat-server-${row.name.replace(/[^\w.-]+/g, "_")}.${ext}`;

/** Groups the reader folded or opened, kept in this browser for the next server. */
const FOLDS_KEY = "delvecat.serverPanel.folds";
function loadFolds(): Record<string, boolean> {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(FOLDS_KEY) ?? "{}");
    return v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).filter(([k, b]) => GROUP_ORDER.includes(k) && typeof b === "boolean")) as Record<string, boolean>
      : {};
  } catch { return {}; }
}
function saveFolds(f: Record<string, boolean>) {
  try { localStorage.setItem(FOLDS_KEY, JSON.stringify(f)); } catch { /* kept for this visit only */ }
}
/** Beside the list only the overview starts open; over the whole page, everything. */
const foldedAtFirst = (title: string, wide: boolean) => !wide && !SECTIONS[0][1].includes(title);

/** Scroll to an element, then put focus on it (or its first button) without scrolling again. */
function goTo(id: string) {
  requestAnimationFrame(() => {
    const el = document.getElementById(id);
    if (!el) return;
    // Clear of the jump bar, which stays at the top of the panel.
    const bar = el.closest(".server-panel")?.querySelector<HTMLElement>(".server-panel-jump");
    if (bar) el.style.scrollMarginTop = `${bar.offsetHeight + 8}px`;
    el.scrollIntoView({ block: "start", behavior: "smooth" });
    (el.querySelector<HTMLElement>("h3[tabindex], h4 button") ?? el).focus({ preventScroll: true });
  });
}

export function ServerPanel({ row, all, compareWith, ctx, maximised, group, onGroup, onMaximise, onCompare, onClose }: {
  row: ServerRow;
  /** Every server, to pick one to compare with. */
  all: ServerRow[];
  compareWith?: ServerRow;
  ctx: Ctx;
  /** Over the whole page (the facts in columns), not a panel on the side. */
  maximised: boolean;
  /** The group to open and go to (from the address), and where to say one was gone to. */
  group?: string; onGroup?: (title: string | null) => void;
  onMaximise: (on: boolean) => void;
  onCompare: (key: string | null) => void; onClose: () => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  const { catalog, stackName, builtAt } = ctx;
  const groups = useMemo(() => serverGroups(row, { catalog, stackName, builtAt }), [row, catalog, stackName, builtAt]);
  const groupsB = useMemo(() => (compareWith ? serverGroups(compareWith, { catalog, stackName, builtAt }) : []), [compareWith, catalog, stackName, builtAt]);
  const glance = useMemo(() => serverGlance(row, { catalog, stackName, builtAt }), [row, catalog, stackName, builtAt]);
  const wide = maximised || !!compareWith;
  // What the reader folded or opened is kept; groups opened by going to them are not.
  const [folds, setFolds] = useState<Record<string, boolean>>(loadFolds);
  const [opened, setOpened] = useState<Record<string, boolean>>(() => (group && GROUP_ORDER.includes(group) ? { [group]: false } : {}));
  const isFolded = (t: string) => opened[t] ?? folds[t] ?? foldedAtFirst(t, wide);
  const setFold = (patch: Record<string, boolean>) => {
    setOpened((o) => Object.fromEntries(Object.entries(o).filter(([t]) => !(t in patch))));
    setFolds((f) => { const n = { ...f, ...patch }; saveFolds(n); return n; });
  };
  const openForNow = (titles: string[]) => setOpened((o) => ({ ...o, ...Object.fromEntries(titles.map((t) => [t, false])) }));
  // The panel takes focus when a server is chosen (or goes to the group the address names);
  // Escape closes it and focus goes back to the server's name in the table.
  useEffect(() => {
    setOpened(group && GROUP_ORDER.includes(group) ? { [group]: false } : {});
    if (group && GROUP_ORDER.includes(group)) goTo(groupId(group));
    else heading.current?.focus();
    // Only when another server is chosen, not on every change of the address.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [row.key]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  });
  const close = () => {
    onClose();
    requestAnimationFrame(() => document.querySelector<HTMLElement>(`[data-server="${CSS.escape(row.key)}"]`)?.focus());
  };
  const main = row.objects.find((e) => e.type === "forwarder" || e.type === "splunkServer") ?? row.objects[0];
  const jump = (title: string) => {
    if (title === "Findings") { goTo("server-group-findings"); return; }
    openForNow([title]);
    onGroup?.(title);
    goTo(groupId(title));
  };
  const download = (kind: "json" | "csv") => {
    const x = serverExport(row, groups, ctx);
    downloadText(fileName(row, kind), kind === "json" ? x.json : x.csv, kind === "json" ? "application/json" : "text/csv");
  };
  const others = all.filter((r) => r.key !== row.key);
  const sameRole = others.filter((r) => r.roles.some((x) => row.roles.includes(x)));
  const otherRole = others.filter((r) => !sameRole.includes(r));
  const sections = SECTIONS.map(([name, titles]) => ({
    name, groups: groups.filter(([t]) => titles.includes(t)), missing: titles.filter((t) => !groups.some(([x]) => x === t)),
  }));
  return (
    <>
      {!wide && <div className="server-panel-backdrop" aria-hidden="true" onClick={close} />}
      <aside className={`server-panel${wide ? " server-panel-max" : ""}`} aria-labelledby="server-panel-title">
        <div className="server-panel-head">
          <h2 id="server-panel-title" ref={heading} tabIndex={-1}>{row.name}{compareWith && <span className="muted"> and {compareWith.name}</span>}</h2>
          <span className="server-panel-actions">
            {!compareWith && (
              <button type="button" className="btn btn-small server-panel-maximise" aria-pressed={maximised}
                title={maximised ? "Back to a panel beside the list" : "Show over the whole page"} onClick={() => onMaximise(!maximised)}>
                <span aria-hidden="true">{maximised ? "⤡ " : "⤢ "}</span>{maximised ? "Restore" : "Maximise"}
              </button>
            )}
            <button type="button" className="btn btn-small" onClick={close} aria-label={`Close ${row.name}`}>Close</button>
          </span>
        </div>
        <p className="server-panel-sub">
          <HealthLabel row={row} /> <RoleTags roles={row.roles} />
        </p>
        <p className="server-panel-links small">
          {main && <Link to={`${entityPath(main.id)}?tab=lineage`}>Open lineage</Link>}
          {row.checks.length > 0 && <> · <Link to={`/findings?q=${encodeURIComponent(row.name)}`}>Show its findings</Link></>}
          {" · "}<button type="button" className="link-btn" onClick={() => download("json")}>Download JSON</button>
          {" · "}<button type="button" className="link-btn" onClick={() => download("csv")}>Download CSV</button>
          {" · "}
          <label className="server-compare-pick">
            Compare with{" "}
            <select value={compareWith?.key ?? ""} onChange={(e) => onCompare(e.target.value || null)}>
              <option value="">—</option>
              {sameRole.length > 0 && <optgroup label="Sharing a role">{sameRole.map((r) => <option key={r.key} value={r.key}>{r.name}</option>)}</optgroup>}
              {otherRole.length > 0 && <optgroup label="Other servers">{otherRole.map((r) => <option key={r.key} value={r.key}>{r.name}</option>)}</optgroup>}
            </select>
          </label>
        </p>
        {compareWith ? (
          <ServerCompare a={row} b={compareWith} groupsA={groups} groupsB={groupsB} />
        ) : (
          <>
            {glance.length > 0 && (
              <ul className="server-glance" aria-label="At a glance">
                {glance.map((g) => (
                  <li key={g.group}>
                    <button type="button" className={`server-glance-item${g.tone ? ` server-glance-${g.tone}` : ""}`} onClick={() => jump(g.group)}>
                      <strong>{g.value.toLocaleString()}</strong> {g.label}
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <nav className="server-panel-jump small" aria-label="Jump to">
              {sections.filter((x) => x.groups.length).map((x) => (
                <button key={x.name} type="button" className="link-btn" onClick={() => { openForNow(x.groups.map(([t]) => t)); goTo(sectionId(x.name)); }}>{x.name}</button>
              ))}
              <select aria-label="Go to group" value="" onChange={(e) => e.target.value && jump(e.target.value)}>
                <option value="">Group…</option>
                {sections.filter((x) => x.groups.length).map((x) => (
                  <optgroup key={x.name} label={x.name}>{x.groups.map(([t]) => <option key={t} value={t}>{t}</option>)}</optgroup>
                ))}
              </select>
              <span className="server-panel-fold">
                <button type="button" className="link-btn" onClick={() => setFold(Object.fromEntries(groups.map(([t]) => [t, true])))}>Fold all</button>
                {" · "}
                <button type="button" className="link-btn" onClick={() => setFold(Object.fromEntries(groups.map(([t]) => [t, false])))}>Unfold all</button>
              </span>
            </nav>
            <h3 id="server-group-findings" tabIndex={-1}>Findings</h3>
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
            {sections.map(({ name, groups: gs, missing }) => (
              <section key={name} id={sectionId(name)} className="server-section" aria-labelledby={`${sectionId(name)}-title`}>
                <h3 id={`${sectionId(name)}-title`} className="server-section-title" tabIndex={-1}>{name}</h3>
                {gs.length > 0 && (
                  <div className="server-panel-groups">
                    {gs.map(([title, fs]) => {
                      const folded = isFolded(title);
                      return (
                        <div key={title} id={groupId(title)} className="server-group">
                          <h4 className="server-group-title">
                            <button type="button" aria-expanded={!folded} aria-controls={`${groupId(title)}-facts`} onClick={() => setFold({ [title]: !folded })}>
                              {title}{folded && <span className="muted server-group-count"> ({fs.length})</span>}
                            </button>
                          </h4>
                          <dl id={`${groupId(title)}-facts`} className="facts" hidden={folded}>
                            {fs.map((f) => <div key={f.label} className={`fact-pair${f.wide ? " fact-wide" : ""}`}><dt>{f.label}</dt><dd>{f.node}</dd></div>)}
                          </dl>
                        </div>
                      );
                    })}
                  </div>
                )}
                {missing.length > 0 && <p className="muted small server-missing">Nothing in this catalog for {missing.join(", ")}.</p>}
              </section>
            ))}
            <h3>In the catalog</h3>
            <ul className="plain-list">
              {objectsByType(row.objects).map((g) => (
                <li key={g.type}>
                  <Link to={entityPath(g.first.id)}>{typeLabel(g.type)}</Link>
                  {g.instances.length > 0 && <span className="muted"> · {g.instances.length === 1 ? stackName(g.instances[0]) : <span title={g.instances.map(stackName).join(", ")}>{plural(g.instances.length, "stack")}</span>}</span>}
                </li>
              ))}
            </ul>
          </>
        )}
      </aside>
    </>
  );
}

/** Two servers side by side, fact by fact; the rows where they differ are marked, or shown alone. */
export function ServerCompare({ a, b, groupsA, groupsB }: { a: ServerRow; b: ServerRow; groupsA: Group[]; groupsB: Group[] }) {
  const [onlyDiff, setOnlyDiff] = useState(false);
  const titles = GROUP_ORDER.filter((t) => groupsA.some(([x]) => x === t) || groupsB.some(([x]) => x === t));
  // "File monitor (3)" on one and "File monitor (2)" on the other are the same row.
  const bare = (gs: Group[]): Group[] => gs.map(([t, fs]) => [t, fs.map((f) => ({ ...f, label: f.label.replace(/ \([\d,]+(?:, [^)]*)?\)$/, "") }))]);
  const get = (gs: Group[], t: string) => bare(gs).find(([x]) => x === t)?.[1] ?? [];
  let differ = 0;
  const sections = titles.map((t) => {
    const fa = get(groupsA, t), fb = get(groupsB, t);
    const labels = [...fa.map((f) => f.label), ...fb.map((f) => f.label).filter((l) => !fa.some((f) => f.label === l))].filter((l) => l !== "More");
    const rows = labels.map((l) => {
      const x = fa.find((f) => f.label === l), y = fb.find((f) => f.label === l);
      const same = (x?.text ?? "") === (y?.text ?? "");
      if (!same) differ++;
      return { l, x, y, same };
    });
    return { t, rows: onlyDiff ? rows.filter((r) => !r.same) : rows };
  }).filter((s) => s.rows.length);
  return (
    <div className="server-compare">
      <p className="server-compare-head">
        <span className="muted">{plural(differ, "fact")} differ{differ === 1 ? "s" : ""}{onlyDiff ? "" : "; they are marked"}.</span>
        <label className="server-compare-only"><input type="checkbox" checked={onlyDiff} onChange={(e) => setOnlyDiff(e.target.checked)} /> Differences only</label>
      </p>
      <table className="mini-table server-compare-table">
        <thead><tr><th>Fact</th><th>{a.name}</th><th>{b.name}</th></tr></thead>
        {sections.map(({ t, rows }) => (
          <tbody key={t}>
            <tr className="server-compare-group"><th colSpan={3}>{t}</th></tr>
            {rows.map(({ l, x, y, same }) => (
              <tr key={l} className={same ? undefined : "server-compare-differs"}>
                <th scope="row">{!same && <span className="visually-hidden">Differs: </span>}{l}</th>
                <td>{x?.node ?? <span className="muted">—</span>}</td>
                <td>{y?.node ?? <span className="muted">—</span>}</td>
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  );
}
