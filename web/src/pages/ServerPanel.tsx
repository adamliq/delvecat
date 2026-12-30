/**
 * One server, beside the Servers list or over the whole page: its findings, then a group of
 * facts per subject (identity, data, inputs, HEC, searches, apps, access...), each one that
 * can be folded and jumped to; downloaded as JSON or CSV; or set beside another server.
 */
import { useEffect, useMemo, useRef, useState, type ReactElement, type ReactNode } from "react";
import { byLabel } from "../lib/alpha";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { trapTab, useNarrow } from "../components/NavParts";
import type { Entity } from "../generated/catalog";
import { fmtWindow, hecFacts, hecStatusText, type HecInfo } from "../components/HecSummary";
import { Sparkline } from "../components/Sparkline";
import type { Catalog } from "../lib/catalog";
import { CHECK_TITLES } from "../lib/findings";
import { downloadText, seriesOfDays, toCsv } from "../lib/health";
import { plural, typeLabel } from "../lib/labels";
import { poolText, poolUsers, ruleAction, workloadOf, workloadSettings } from "../lib/workload";
import { entityPath } from "../lib/routes";
import { useFlow } from "../lib/useFlow";
import { deploymentTier, deploymentTierText, forwardingPlace, forwardingTierText, receiveForward, receiveForwardText } from "../lib/serverTiers";
import {
  accessStats, appStats, appUpdateText, deploymentServing, exposure, indexStats, licenceDaily, outputText, outputsOf,
  clusterInfo, deployedOutputs, HEAVY_SECS, QUIET_INDEXES, receiversOf, searchLimits, searchStats, sendersTo, serverChanges, summaries,
} from "../lib/serverDetail";
import {
  ageText, blockedQueues, licencePct, licencePool, hecTokens, INPUT_KINDS, inputKindLabel, isStale, kbText, num, objectsByType, props, queueText, serverFacts, serverInputs, str,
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

/** The server's health; in the table with its finding count, in the panel spelled out (a bare
 * "Critical (7)" reads as seven critical findings). */
export function HealthLabel({ row, long }: { row: ServerRow; long?: boolean }) {
  if (!row.health) return null;
  const n = row.checks.length;
  return <span className={`status-label status-${tone(row.health)}`}>{HEALTH_LABEL[row.health]}{n ? (long ? ` · ${n} ${n === 1 ? "finding" : "findings"}` : ` (${n})`) : ""}</span>;
}

export function RoleTags({ roles }: { roles: string[] }) {
  const shown = roles.slice(0, CELL_ROLES), rest = roles.slice(CELL_ROLES);
  return (
    <span className="role-tags">
      {shown.map((r) => <span key={r} className="role-tag">{r}</span>)}
      {rest.length > 0 && <span className="role-tag role-more" title={rest.join(", ")}><span aria-hidden="true">+{rest.length}</span><span className="visually-hidden">and {rest.join(", ")}</span></span>}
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
const gb = (mbs: number) => `${(mbs / 1024).toFixed(1)} GB`;
const mb = (n: number) => (n > 0 && n < 0.1 ? "< 0.1 MB" : n >= 1024 ? `${(n / 1024).toFixed(1)} GB` : `${n.toLocaleString(undefined, { maximumFractionDigits: 1 })} MB`);

/** Linked objects, one a line, each with its finding mark and a note. */
function Links({ items, note, max = 12, marks = true }: { items: Entity[]; note?: (e: Entity) => ReactNode; max?: number; marks?: boolean }) {
  const shown = items.slice(0, max);
  return (
    <ul className="plain-list server-link-list">
      {shown.map((e) => (
        <li key={e.id}>{marks && <HealthMark e={e} />}<Link to={entityPath(e.id)}>{nameOf(e)}</Link>{note && <span className="muted">{note(e)}</span>}</li>
      ))}
      {items.length > max && <li className="muted">and {items.length - max} more</li>}
    </ul>
  );
}
const linksText = (items: Entity[]) => items.map(nameOf).join(", ");

/** The panel's sections and the groups in each, in the order it shows them. */
export const SECTIONS: [section: string, groups: string[]][] = [
  // State first: what is wrong shows before what the server is.
  ["Overview", ["Indexer cluster", "Resources", "License", "Service", "Identity"]],
  ["Data", ["Data", "Data flow", "Indexes", "Inputs", "HEC"]],
  ["Workload", ["Searches", "Apps", "Data models and summaries", "Workload management"]],
  ["Security", ["Access", "Exposure"]],
  ["Management", ["Deployment", "Deployment server", "Changes since the last build", "Seen by"]],
];
/** The groups, in the order the panel shows them. */
export const GROUP_ORDER = SECTIONS.flatMap(([, gs]) => gs);
/** The section (page) a group is on; findings are on the overview. */
export const sectionOf = (group: string) => SECTIONS.find(([, gs]) => gs.includes(group))?.[0] ?? SECTIONS[0][0];
/** A section's name in the address (sec=data). */
export const sectionParam = (name: string) => name.toLowerCase().replace(/[^a-z0-9]+/g, "-");

export interface Ctx {
  catalog: Catalog; stackName: (id: string) => string; builtAt?: string;
  /** Every server, for what links servers: where a forwarder sends, its cluster. */
  all?: ServerRow[];
}

/** A status word in its colour, with a mark (not colour alone). */
const Status = ({ tone: t, children }: { tone: "good" | "warning" | "critical"; children: ReactNode }) => (
  <span className={`status-label status-${t}`}>{t === "critical" ? "✕ " : t === "warning" ? "! " : ""}{children}</span>
);
type Tone = "good" | "warning" | "critical";
/** A bar for a share (0–1); the number beside it says the same, so it is hidden from screen readers. */
const Meter = ({ share, tone }: { share: number; tone?: Tone }) => (
  <span className="server-meter" aria-hidden="true"><span className={`server-meter-fill${tone ? ` server-meter-${tone}` : ""}`} style={{ width: `${Math.max(2, Math.min(100, share * 100))}%` }} /></span>
);
/** Counts as a short two-column list, the non-zero ones in a tone. */
const Counts = ({ rows, tone }: { rows: [string, number][]; tone?: Tone }) => (
  <ul className="plain-list server-count-list">
    {rows.map(([label, n]) => <li key={label}><span>{label}</span><span className="num">{tone && n > 0 ? <Status tone={tone}>{n.toLocaleString()}</Status> : n.toLocaleString()}</span></li>)}
  </ul>
);
/** splunkd's colours (and KV store and license states) in the Monitoring Console's tones. */
const colourTone = (c?: string): Tone | undefined =>
  !c ? undefined : /^(green|ready|ok|valid)$/i.test(c) ? "good" : /^(red|failed|expired|invalid)$/i.test(c) ? "critical" : "warning";
/** File names that may break at a slash or dot, not in the middle of a word. */
const breakable = (s: string): ReactNode => s.split(/(?<=[/\\])/).flatMap((part, i) => (i ? [<wbr key={i} />, part] : [part]));
const pctText = (share: number) => (share >= 0.01 ? `${Math.round(share * 100)}%` : "under 1%");
/** A queue blocked this share of its samples, toned as the Blocked queues finding grades it. */
const blockedTone = (share: number): "critical" | "warning" | undefined => (share >= 0.1 ? "critical" : share >= 0.01 ? "warning" : undefined);
/** "-24h" as "24 h", "-7d" as "7 days", for a short label. */
const shortWindow = (w?: string) => { const m = w && /^-(\d+)([dhm])$/.exec(w); return m ? (m[2] === "d" ? `${m[1]} day${m[1] === "1" ? "" : "s"}` : `${m[1]} ${m[2] === "h" ? "h" : "min"}`) : undefined; };
const FORWARDER_ROLES = ["Universal forwarder", "Heavy forwarder", "Light forwarder", "Stream forwarder"];
const WINDOWS_KINDS = new Set(["WinEventLog", "perfmon", "WinRegMon", "WinHostMon", "WinNetMon", "admon", "WinPrintMon"]);
const ago = (iso: string | undefined, ref: string | undefined) => (iso ? ageText(iso, ref) : "");

/** Every group of facts about a server, in the panel's order. Empty groups are left out. */
export function serverGroups(row: ServerRow, { catalog, stackName, builtAt, all = [] }: Ctx): Group[] {
  const extra = serverFacts(row);
  const cluster = clusterInfo(row, all);
  const version = [row.version, ...row.otherVersions].filter(Boolean).join(", ");
  const sender = !row.built.length && row.roles.some((r) => FORWARDER_ROLES.includes(r));
  const internal = row.indexes.filter((i) => i.startsWith("_")), user = row.indexes.filter((i) => !i.startsWith("_"));
  const more = (title: string, skip: string[] = []) => (extra[title] ?? []).filter(([label]) => !skip.some((x) => label.startsWith(x))).map(([label, v]) => fact(label, v));
  const extraOf = (title: string, label: string) => (extra[title] ?? []).find(([l]) => l.startsWith(label));
  // Rarely needed, and the panel's heading says the name: kept with where it is seen from.
  const BUILD_FACTS = ["Server name", "Product", "Build"];
  const dsTier = deploymentTier(catalog, row);
  const place = forwardingPlace(catalog, row);
  const groups: Group[] = [
    ["Identity", facts(
      fact("Roles", row.roles.join(", ")),
      dsTier && fact("Deployment server tier", deploymentTierText(dsTier)),
      fact("Receives and forwards", receiveForwardText(receiveForward(catalog, row, place))),
      place && fact("Forwarding tier", forwardingTierText(place)),
      cluster?.newerVersion
        ? rich("Version", <>{version} <Status tone="warning">older than its cluster ({cluster.newerVersion})</Status></>, `${version} (older than its cluster: ${cluster.newerVersion})`)
        : fact("Version", version),
      fact("OS", row.os),
      fact("IP address", row.ip),
      fact("Stacks built here", row.built.map((i) => stackName(i.id)).join(", ")),
      ...more("Identity", BUILD_FACTS),
    )],
    ["Service", facts(...more("Service"))],
    ["Resources", facts(
      fact("CPU cores", row.cpuCores),
      fact("Memory", row.memoryMB ? `${(row.memoryMB / 1024).toFixed(1)} GB` : undefined),
      fact("In use", [row.cpuUsedPct !== undefined ? `CPU ${row.cpuUsedPct}%` : "", row.memUsedPct !== undefined ? `memory ${row.memUsedPct}%` : ""].filter(Boolean).join(", ")),
      healthFact(row.splunkdHealth, extraOf("Resources", "splunkd features not green")?.[1]),
      fact("Running since", when(row.startedAt)),
      ...(() => {
        const kv = extraOf("Resources", "KV store")?.[1];
        const state = kv?.split(",")[0].trim();
        return [kv ? rich("KV store", <><Status tone={colourTone(state) ?? "warning"}>{state}</Status>{kv.slice(state!.length)}</>, kv) : undefined];
      })(),
      // The certificate is a security fact (and the stack-wide list is the finding's): see Exposure.
      ...more("Resources", ["splunkd features not green", "KV store", "Default certificate"]),
    )],
    ["Indexer cluster", clusterGroup(row, cluster, builtAt)],
    ["License", licenceGroup(row, extra.License ?? [])],
    ["Data", facts(
      // What the stacks received from it: on a forwarder, what it sent.
      fact(sender ? "Sent (24 h)" : "Received (24 h)", kbText(row.kbReceived24h)),
      row.indexes.length > 0 && rich("Forwards into indexes", (
        <>{user.join(", ")}{internal.length > 0 && <span className="muted" title={internal.join(", ")}>{user.length ? " + " : ""}{internal.length} internal</span>}</>
      ), row.indexes.join(", ")),
      fact("Sourcetypes sent", row.sourcetypeCount),
      fact("Streams sent (inventory window)", row.streams.length ? `${row.streams.join(", ")}${row.streamEvents !== undefined ? ` (${row.streamEvents.toLocaleString()} events)` : ""}` : undefined),
      fact("Indexes what it forwards", row.indexAndForward),
      queuesFact(row, extraOf("Data", "Queues blocked")),
      ...more("Data", ["Queues blocked"]),
    )],
    ["Data flow", flowGroup(catalog, row, all)],
    ["Indexes", indexesGroup(catalog, row)],
    ["Inputs", inputsGroup(serverInputs(catalog, row), stackName, /linux/i.test(row.os ?? ""))],
    ["HEC", hecGroup(row, hecTokens(catalog, row))],
    ["Searches", searchesGroup(catalog, row)],
    ["Apps", appsGroup(catalog, row)],
    ["Data models and summaries", summariesGroup(catalog, row)],
    ["Workload management", workloadGroup(catalog, row)],
    ["Access", accessGroup(catalog, row, builtAt)],
    ["Exposure", exposureGroup(catalog, row)],
    ["Deployment", facts(
      fact("Managed by", row.managedBy.map(stackName).join(", ")),
      fact("Server classes", row.serverClasses.join(", ")),
      fact("Deployed apps", row.apps.join(", ")),
      ...more("Deployment").map((f) => f && f.label === "Last phoned home" && isStale(row, builtAt)
        ? rich(f.label, <>{f.text} <Status tone="warning">{ago(row.lastSeen, builtAt)}</Status></>, f.text) : f),
    )],
    ["Deployment server", servingGroup(catalog, row)],
    ["Changes since the last build", changesGroup(catalog, row)],
    ["Seen by", facts(
      fact("Stacks", row.stacks.map(stackName).join(", ")),
      fact("As they see it", row.states.join("; ")),
      ...BUILD_FACTS.map((l) => fact(l, extraOf("Identity", l)?.[1])),
      row.lastSeen !== undefined && (isStale(row, builtAt)
        ? rich("Last seen", <><Status tone="warning">{ageText(row.lastSeen, builtAt)}</Status> ({when(row.lastSeen)}): not in the 24 hours before the build</>, `${ageText(row.lastSeen, builtAt)} (${when(row.lastSeen)})`)
        : fact("Last seen", `${ageText(row.lastSeen, builtAt)} (${when(row.lastSeen)})`)),
    )],
  ];
  // Several stacks built on one machine can say the same thing: each fact once.
  return groups.map(([t, fs]): Group => {
    const seen = new Set<string>();
    return [t, fs.filter((f) => !seen.has(`${f.label}\u0000${f.text}`) && Boolean(seen.add(`${f.label}\u0000${f.text}`)))];
  }).filter(([, fs]) => fs.length > 0)
    .sort(([a], [b]) => GROUP_ORDER.indexOf(a) - GROUP_ORDER.indexOf(b));
}

/** splunkd's health in its colour, with the features that are not green beside it. */
function healthFact(health: string | undefined, features: string | undefined): Fact | undefined {
  if (!health && !features) return undefined;
  // "File Monitor Input / Ingestion Latency (yellow); …"
  const parts = (features ?? "").split("; ").filter(Boolean).map((x) => { const m = /^(.*) \((\w+)\)$/.exec(x); return m ? { name: m[1], colour: m[2] } : { name: x, colour: "" }; });
  // As the Monitoring Console does: the worst feature is the server's colour.
  const rank = (c?: string) => (c === "red" ? 2 : c === "yellow" ? 1 : c === "green" ? 0 : -1);
  const worst = [health, ...parts.map((f) => f.colour)].reduce<string | undefined>((a, c) => (rank(c) > rank(a) ? c : a), undefined);
  return rich("splunkd health", (
    <>
      {worst && <Status tone={colourTone(worst) ?? "warning"}>{worst}</Status>}
      {health && worst !== health && <span className="muted"> (splunkd reports {health} overall)</span>}
      {parts.length > 0 && <ul className="plain-list server-link-list">
        {parts.map((f) => <li key={f.name}><Status tone={colourTone(f.colour) ?? "warning"}>{f.colour || "not green"}</Status> {f.name}</li>)}
      </ul>}
    </>
  ), [health, features && `not green: ${features}`].filter(Boolean).join("; "));
}

/** Blocked queues in pipeline order, each with the share of the window it was blocked; the one
 * the finding blames (the most blocked) in the finding's tone. */
function queuesFact(row: ServerRow, extra: [string, string | undefined] | undefined): Fact | undefined {
  const qs = blockedQueues(row);
  if (!qs.length || !extra) return undefined;
  const status = row.checks.find((c) => c.check === "queueBlocked")?.status;
  const worst = Math.max(...qs.map((q) => q.share));
  const tone = (q: { share: number }): Tone => (status === "critical" && q.share === worst ? "critical" : "warning");
  return rich(extra[0], (
    <table className="mini-table server-queue-table">
      <caption className="visually-hidden">Blocked queues, in pipeline order</caption>
      <thead><tr><th scope="col">Queue</th><th scope="col" className="num">Blocked</th><th aria-hidden="true" /></tr></thead>
      <tbody>
        {qs.map((q) => (
          <tr key={q.queue}><th scope="row">{q.queue.split("_").flatMap((part, i) => (i ? [<wbr key={i} />, `_${part}`] : [part]))}</th><td className="num"><Status tone={tone(q)}>{pctText(q.share)}</Status></td><td className="server-queue-bar" aria-hidden="true"><Meter share={q.share} tone={tone(q)} /></td></tr>
        ))}
      </tbody>
    </table>
  ), extra[1] ?? qs.map(queueText).join(" → "));
}

function licenceGroup(row: ServerRow, base: [string, string | undefined][]): Fact[] {
  const pct = licencePct(row);
  const out = facts(...base.map(([label, v]): Fact | undefined => {
    if (!v) return undefined;
    if (label === "License state") return rich(label, <Status tone={colourTone(v) ?? "warning"}>{v}</Status>, v);
    if (label.startsWith("License used today") && pct !== undefined) {
      const tone: Tone | undefined = pct >= 100 ? "critical" : pct >= 90 ? "warning" : undefined;
      return rich(label, <span className="server-meter-line"><Meter share={pct / 100} tone={tone} />{tone ? <Status tone={tone}>{v}</Status> : v}</span>, v);
    }
    // Messages licensing shows now, for the pool; the series below is the total a day.
    if (label === "License messages") {
      return /\b(WARN|ERROR)\b/.test(v) ? rich("License messages (now)", <Status tone={/\bERROR\b/.test(v) ? "critical" : "warning"}>{v}</Status>, v) : fact("License messages (now)", v);
    }
    return fact(label, v);
  }));
  const d = licenceDaily(row);
  if (d) {
    const avg = d.counts.reduce((a, b) => a + b, 0) / d.counts.length, max = Math.max(...d.counts);
    const inst = row.objects.find((e) => e.type === "instance");
    const quota = inst ? num(((inst.properties ?? {}) as Record<string, Record<string, unknown>>).observed?.licenseQuotaMB) : undefined;
    const over = quota ? d.counts.filter((c) => c > quota).length : 0;
    // On a license manager the license log covers every license peer, not this server alone.
    const pool = row.roles.includes("License manager");
    const note = `average ${gb(avg)}, peak ${gb(max)}${quota ? `, quota ${gb(quota)}` : ""}`;
    // In GB, as licensing shows it.
    const inGb = { ...d, counts: d.counts.map((c) => Math.round(c / 102.4) / 10) };
    // From RolloverSummary, written as each day closes: the days before today.
    out.push(rich(`Used a day${pool ? ", all license peers" : ""} (${plural(d.counts.length, "day")} before today)`, (
      <><Sparkline series={inGb} width={140} unit="GB" showUnit limit={quota ? Math.round(quota / 102.4) / 10 : undefined} limitLabel="quota" label="License used per day" /><span className="muted small server-spark-note">{note}</span></>
    ), `${d.counts.map((c) => Math.round(c)).join(" ")} MB (${note})`));
    if (quota) {
      out.push(over
        ? rich("Days over quota", <><Status tone="warning">{over}</Status> of {d.counts.length}<span className="muted">: Splunk counts a license warning for each</span></>, `${over} of ${d.counts.length} days`)
        : rich("Days over quota", <>none of {d.counts.length}{pool ? " (all peers together; one pool can still go over its own quota)" : ""}</>, `0 of ${d.counts.length} days`));
    }
  }
  return out;
}

/** The indexer cluster: this server as a peer (from the manager's reading), and, on the
 * manager, whether the cluster keeps its copies, with its other members. */
function clusterGroup(row: ServerRow, c: ReturnType<typeof clusterInfo>, builtAt?: string): Fact[] {
  if (!c) return [];
  const m = c.state;
  // Another server's reading: say whose, and how old when that server has not been seen lately.
  const age = c.managerRow && builtAt && isStale(c.managerRow, builtAt) ? `, ${ageText(c.managerRow.lastSeen, builtAt)}` : "";
  const factor = (n: number | undefined, met: boolean | undefined) =>
    n === undefined ? undefined : met === false ? <>{n} <Status tone="critical">not met</Status></> : met ? `${n}, met` : String(n);
  const peerTone = (s?: string) => (!s ? undefined : /^up$/i.test(s) ? "good" : "critical") as "good" | "critical" | undefined;
  return facts(
    fact("Cluster", [c.label, row.site ? `site ${row.site}` : ""].filter(Boolean).join(", ")),
    // Peer status, buckets and the factors below are all the manager's reading.
    c.managerRow && rich("As read by", <><Link to={`/servers?sel=${encodeURIComponent(c.managerRow.key)}`}>{c.managerRow.name}</Link>, the manager{age && <>, <Status tone="warning">{age.slice(2)}</Status></>}</>, `${c.managerRow.name}, the manager${age}`),
    c.peer?.status !== undefined && rich("Peer status", <Status tone={peerTone(c.peer.status)!}>{c.peer.status}</Status>, c.peer.status),
    c.peer?.searchable !== undefined && rich("Searchable", c.peer.searchable ? "yes" : <Status tone="critical">no</Status>, c.peer.searchable ? "yes" : "no"),
    fact("Buckets", c.peer?.buckets),
    m?.replicationFactor !== undefined && rich("Replication factor", factor(m.replicationFactor, m.replicationFactorMet), `${m.replicationFactor}${m.replicationFactorMet === false ? " (not met)" : ""}`),
    m?.searchFactor !== undefined && rich("Search factor", factor(m.searchFactor, m.searchFactorMet), `${m.searchFactor}${m.searchFactorMet === false ? " (not met)" : ""}`),
    m?.maintenanceMode === true && rich("Maintenance mode", <Status tone="warning">on</Status>, "on"),
    m?.indexingReady === false && rich("Ready to index", <Status tone="critical">no</Status>, "no"),
    c.members.length > 0 && rich(`${c.manager ? "Peers" : "Other members"} (${c.members.length})`, (
      <ul className="plain-list server-link-list">
        {c.members.map((r) => (
          <li key={r.key}><Link to={`/servers?sel=${encodeURIComponent(r.key)}`}>{r.name}</Link>
            <span className="muted"> · {[r.roles.filter((x) => x.startsWith("Cluster")).join(", "), r.version, r.states.find((s) => s.startsWith("indexer cluster peer"))?.replace("indexer cluster peer: ", "")].filter(Boolean).join(" · ")}</span></li>
        ))}
      </ul>
    ), c.members.map((r) => r.name).join(", ")),
  );
}

function flowGroup(catalog: Catalog, row: ServerRow, all: ServerRow[]): Fact[] {
  const from = sendersTo(catalog, row), to = outputsOf(catalog, row);
  const out: Fact[] = [];
  // A forwarder: the servers that received its data, and the outputs its deployment apps set.
  const receivers = receiversOf(row, all);
  if (receivers.length) {
    out.push(rich(`Sends to (${receivers.length})`, (
      <ul className="plain-list server-link-list">
        {receivers.map((x) => (
          <li key={x.row.key}><Link to={`/servers?sel=${encodeURIComponent(x.row.key)}`}>{x.row.name}</Link>
            <span className="muted">{x.kbReceived24h !== undefined ? ` · ${kbText(x.kbReceived24h)} in 24 h` : ""}</span></li>
        ))}
        {receivers.length > 1 && receivers.some((x) => x.kbReceived24h !== undefined) && (
          <li className="muted small">Each as that receiver&apos;s stack counted it: load-balanced, they share what it sent; cloned, each gets all of it.</li>
        )}
      </ul>
    ), receivers.map((x) => `${x.row.name}${x.kbReceived24h !== undefined ? ` (${kbText(x.kbReceived24h)})` : ""}`).join(", ")));
    // Its output queue blocked while a receiver's queues were: the receiver holds it up.
    const mine = blockedQueues(row);
    if (mine.some((q) => q.queue.startsWith("tcpout"))) {
      const cause = receivers.map((x) => ({ r: x.row, q: blockedQueues(x.row) })).filter((x) => x.q.length);
      if (cause.length) {
        out.push(rich("May contribute", (
          <>{cause.map((x, i) => <span key={x.r.key}>{i > 0 && "; "}<Link to={`/servers?sel=${encodeURIComponent(x.r.key)}`}>{x.r.name}</Link>: {x.q.map(queueText).join(", ")} blocked</span>)}
            <span className="muted">: when a receiver&apos;s queues fill, this forwarder&apos;s output waits</span></>
        ), cause.map((x) => `${x.r.name}: ${x.q.map(queueText).join(", ")} blocked`).join("; ")));
      }
    }
  }
  const deployed = deployedOutputs(catalog, row);
  if (deployed.length) {
    out.push(rich(`Outputs from deployment apps (${deployed.length})`, (
      <ul className="plain-list server-link-list">
        {deployed.map((e) => <li key={e.id}><Link to={entityPath(e.id)}>{nameOf(e)}</Link><span className="muted"> · {outputText(e)} · from {str(props(e).deploymentApp)}</span></li>)}
      </ul>
    ), deployed.map((e) => `${nameOf(e)}: ${outputText(e)}`).join("; ")));
  }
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
  const empty = stats.filter((s) => s.empty && !s.index.name.startsWith("_") && !QUIET_INDEXES.has(s.index.name));
  const capFirst = stats.filter((s) => s.capFirstDays !== undefined);
  const retention = (s: (typeof stats)[number]) => s.retentionDays === undefined ? "—" : s.retentionDefault ? "6 y (default)" : `${Math.round(s.retentionDays).toLocaleString()} d`;
  const top = stats.slice(0, 10);
  // A search head or forwarder knows of the stack's indexes; only an indexer holds them.
  const stores = row.roles.some((r) => r === "Indexer" || r === "Cluster peer");
  const table = (rows: typeof stats, caption: string) => (
    <table className="mini-table server-index-table">
      <caption className="visually-hidden">{caption}</caption>
      <thead><tr><th scope="col">Index</th><th className="num">Size</th><th className="num col-cap" title="Share of its size cap (maxTotalDataSizeMB)">Of cap</th><th className="num">Events</th><th className="num col-retention">Retention</th><th className="num">License/day</th></tr></thead>
      <tbody>
        {rows.map((s) => (
          <tr key={s.index.id}>
            <th scope="row" className="server-index-name"><HealthMark e={s.index} /><Link to={entityPath(s.index.id)}>{s.index.name}</Link></th>
            <td className="num">{s.sizeMB !== undefined ? mb(s.sizeMB) : "—"}</td>
            <td className="num col-cap">{s.capUsed === undefined ? "—" : s.capUsed >= 0.9 ? <Status tone="warning">{Math.round(s.capUsed * 100)}%</Status> : s.capUsed < 0.01 ? "< 1%" : `${Math.round(s.capUsed * 100)}%`}</td>
            <td className="num">{s.events?.toLocaleString() ?? "—"}</td>
            <td className="num col-retention">{retention(s)}</td>
            <td className="num">{s.licenceMBPerDay !== undefined ? mb(s.licenceMBPerDay) : "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
  return facts(
    fact(stores ? "Stored here" : "Known to the stack", `${stats.length} (${mb(size)}, ${events.toLocaleString()} events)`),
    empty.length > 0 && rich("Receiving nothing", <Links items={empty.map((s) => s.index)} />, linksText(empty.map((s) => s.index))),
    capFirst.length > 0 && rich("Size cap before retention", (
      <>
        <Links items={capFirst.map((s) => s.index)} note={(e) => ` · cap in about ${Math.round(capFirst.find((s) => s.index === e)!.capFirstDays!).toLocaleString()} days`} />
        <span className="muted small">Estimated from its license volume a day (on disk about half): its oldest data is then removed by size, before its retention.</span>
      </>
    ), capFirst.map((s) => `${s.index.name} (~${Math.round(s.capFirstDays!)} d)`).join(", ")),
    { ...rich(stats.length > top.length ? "Largest" : "By size", (
      <>
        {table(top, stats.length > top.length ? `The ${top.length} largest indexes` : "Indexes by size")}
        {stats.length > top.length && <details className="card-details"><summary>All {stats.length}</summary>{table(stats.slice(top.length), `The other ${stats.length - top.length} indexes`)}</details>}
      </>
    ), stats.map((s) => `${s.index.name} ${s.sizeMB ?? "?"} MB${s.capUsed !== undefined ? ` (${Math.round(s.capUsed * 100)}% of cap)` : ""} ${s.events ?? "?"} events, retention ${retention(s)}`).join("; ")), wide: true },
  );
}

/** Every input on the server: a line per Splunk input kind and one for add-ons' modular inputs,
 * each linked; disabled ones say so, and inputs a deployment server sends say which app they come in. */
function inputsGroup(inputs: [string, ServerInput[]][], stackName: (id: string) => string, linux = false): Fact[] {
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
          <Link to={entityPath(e.id)}>{breakable(shortName(e))}</Link>
          {scheme && <span className="muted"> · {scheme}</span>}
          {e.disabled && <span className="muted"> · disabled</span>}
          {linux && !e.disabled && WINDOWS_KINDS.has(str(props(e).kind) ?? "") && <> · <Status tone="warning">Windows only: never runs here</Status></>}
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
  const windows = linux ? all.filter((x) => WINDOWS_KINDS.has(str(props(x.input).kind) ?? "")) : [];
  if (windows.length) {
    out.push(rich("On Linux", `${plural(windows.length, "Windows input")} (${windows.filter((x) => !x.input.disabled).length} enabled): Windows-only inputs never run on Linux; remove them or the app that sets them`,
      `${windows.length} Windows inputs`));
  }
  if (inputs.some(([k]) => k === "udp")) {
    out.push(rich("UDP syslog", <span className="muted">Syslog straight into Splunk over UDP is lost while splunkd restarts; Splunk recommends a syslog collector (such as Splunk Connect for Syslog) in front.</span>, "syslog over UDP: consider a syslog collector"));
  }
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
    for (const [k, v] of hecFacts(h)) out.push(hecFact(h, k, v));
    if (h.invalidTokenRequests && !h.totals?.authFailures) {
      out.push(rich("Invalid tokens", <span className="status-label status-warning">! {h.invalidTokenRequests.toLocaleString()} requests</span>, `${h.invalidTokenRequests} requests`));
    }
  }
  if (tokens.length) {
    const unused = tokens.filter((t) => t.usage?.unused).length, off = tokens.filter((t) => t.disabled).length;
    const note = (t: Entity) => {
      const ev = num((t.usage as Record<string, unknown> | undefined)?.hecEvents);
      const p = props(t);
      const target = [
        str(p.index) && `→ ${str(p.index)}${str(p.sourcetype) ? ` (${str(p.sourcetype)})` : ""}`,
        Array.isArray(p.allowedIndexes) && (p.allowedIndexes as string[]).length > 1 && `may write ${(p.allowedIndexes as string[]).join(" and ")}`,
        p.useAck === true && "acknowledged",
      ].filter(Boolean).join(", ");
      const use = t.disabled ? "disabled" : t.usage?.unused ? "no events" : ev !== undefined ? `${ev.toLocaleString()} events` : undefined;
      return [use, target].filter(Boolean).join(" · ") || undefined;
    };
    const events = (t: Entity) => num((t.usage as Record<string, unknown> | undefined)?.hecEvents);
    const target = (t: Entity) => { const p = props(t); return str(p.index) ? `${str(p.index)}${str(p.sourcetype) ? ` : ${str(p.sourcetype)}` : ""}` : "—"; };
    const also = (t: Entity) => { const a = props(t).allowedIndexes; return Array.isArray(a) && a.length > 1 ? `may write ${(a as string[]).join(", ")}` : ""; };
    out.push({ ...rich(`Tokens (${tokens.length})`, (
      <table className="mini-table server-token-table">
        <caption className="visually-hidden">HEC tokens, busiest first</caption>
        <thead><tr><th scope="col">Token</th><th className="num">Events</th><th>Index : sourcetype</th><th>Ack</th><th>State</th></tr></thead>
        <tbody>
          {tokens.map((t) => {
            const quiet = t.disabled || t.usage?.unused;
            return (
              <tr key={t.id} className={quiet ? "muted" : undefined}>
                <th scope="row"><Link to={entityPath(t.id)}>{t.name.replace(/^http:\/\//, "")}</Link></th>
                <td className="num">{events(t)?.toLocaleString() ?? "—"}</td>
                <td>{target(t)}{also(t) && <span className="muted small server-spark-note">{also(t)}</span>}</td>
                <td>{props(t).useAck === true ? "yes" : "—"}</td>
                <td>{t.disabled ? "disabled" : t.usage?.unused ? "no events" : "in use"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    ), tokens.map((t) => `${t.name.replace(/^http:\/\//, "")}${note(t) ? ` (${note(t)})` : ""}`).join(", ")), wide: true });
    if (unused || off) out.push(fact("Not in use", [off && `${off} disabled`, unused && `${unused} with no events`].filter(Boolean).join(", "))!);
  }
  return out;
}

/** HEC's problem counts as a list, and its queue as how full it got. */
function hecFact(h: HecInfo, label: string, v: string): Fact {
  const t = h.totals, q = h.queue;
  if (label === "Problems" && t) {
    const rows: [string, number][] = [
      ["Errors", t.errors ?? 0], ["Parser errors (malformed data)", t.parserErrors ?? 0], ["Failed authentication", t.authFailures ?? 0],
      ["To a disabled token", t.toDisabled ?? 0], ["To a wrong URL", t.incorrectUrl ?? 0], ["Oversized events", t.oversized ?? 0],
    ];
    return rich(label, <><Counts rows={rows.filter(([, n]) => n > 0)} tone="warning" />{h.usageWindow && <span className="muted small">in {fmtWindow(h.usageWindow)}{(t.servers ?? 0) > 1 ? `, on ${t.servers} servers` : ""}</span>}</>, v);
  }
  if (label === "Queue" && q?.maxSizeKb && q.peakKb != null) {
    const share = q.peakKb / q.maxSizeKb;
    // Blocked as the Blocked queues finding grades it (share of the samples); else how full it got.
    const blocked = q.blockedSamples && q.samples ? q.blockedSamples / q.samples : 0;
    const tone: Tone | undefined = blockedTone(blocked) ?? (share >= 0.8 ? "warning" : undefined);
    const rest = v.replace(/^capacity [\d,]+ KB, peak [\d,]+ KB \/ /, "");
    return rich("Queue", (
      <><span className="server-meter-line"><Meter share={share} tone={tone} />{tone
        ? <Status tone={tone}>peak {q.peakKb.toLocaleString()} KB of {q.maxSizeKb.toLocaleString()} KB ({pctText(share)}){q.blockedSamples ? `, blocked ${pctText(blocked)} of the time` : ""}</Status>
        : <>peak {q.peakKb.toLocaleString()} KB of {q.maxSizeKb.toLocaleString()} KB ({pctText(share)})</>}</span>
        <span className="muted small server-spark-note">{rest}</span></>
    ), v);
  }
  return rich(label, v, v);
}

/** The height of the server's name in the menu bar, shown once the heading has scrolled away. */
const NAME_ROW = 30;

/** A group with more facts than this may break across columns (between its facts). */
const LONG_GROUP = 16;

/** Fewer scheduled runs than this, and the share skipped is not coloured. */
const SKIP_MIN_RUNS = 50;

/** Checks named in "By check" before "and N more". */
const BY_CHECK = 5;

function searchesGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const s = searchStats(catalog, row);
  if (!s.scheduled.length && !s.correlation.length) return [];
  const window = s.window === "-24h" ? " (24 h)" : s.window ? ` (${s.window})` : "";
  const skipShare = s.runs ? s.skipped / s.runs : 0;
  const skipText = `${s.skipped.toLocaleString()} skipped${s.runs ? ` (${Math.round(skipShare * 100)}%)` : ""}`;
  const lim = searchLimits(row);
  const byCheck = s.attention.map((a): [string, number] => [attentionLabel(a.reason), a.searches.length]);
  return facts(
    fact("Scheduled searches", s.scheduled.length),
    fact("Correlation searches", s.correlation.length || undefined),
    s.runs > 0 && rich(`Scheduler${window}`, (
      <>{s.runs.toLocaleString()} runs, {skipShare >= 0.05 && s.runs >= SKIP_MIN_RUNS ? <Status tone="warning">{skipText}</Status> : skipText}, {s.failed.toLocaleString()} failed</>
    ), `${s.runs} runs, ${skipText}, ${s.failed} failed`),
    lim && rich("Searches at once", (
      <>{lim.total} in all, {lim.scheduler} for the scheduler ({lim.summaries} of them for acceleration)
        <span className="muted small server-spark-note">limits.conf{lim.defaults ? " defaults" : ""}: base_max_searches + max_searches_per_cpu × {lim.cores} cores; the scheduler gets max_searches_perc of that</span></>
    ), `${lim.total} total, ${lim.scheduler} scheduler, ${lim.summaries} summaries (${lim.cores} cores${lim.defaults ? ", defaults" : ""})`),
    byCheck.length > 0 && rich("By check", (
      <><Counts rows={byCheck.slice(0, BY_CHECK)} />{byCheck.length > BY_CHECK && <span className="muted small" title={byCheck.slice(BY_CHECK).map(([l, n]) => `${l} ${n}`).join(", ")}>and {byCheck.length - BY_CHECK} more</span>}</>
    ), byCheck.map(([l, n]) => `${l} ${n}`).join(", ")),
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
    fact("Apps", `${a.all.length}${a.disabled.length + a.builtInDisabled.length ? `, ${a.disabled.length + a.builtInDisabled.length} disabled` : ""}`),
    a.updates.length > 0 && rich(`Newer on Splunkbase (${a.updates.length})`, <Links items={a.updates} marks={false} note={(e) => ` · ${appUpdateText(e)}`} />,
      a.updates.map((e) => `${nameOf(e)} ${appUpdateText(e)}`).join(", ")),
    a.incompatible.length > 0 && rich("Not for this Splunk version", <Links items={a.incompatible} />, linksText(a.incompatible)),
    (a.disabled.length > 0 || a.builtInDisabled.length > 0) && rich("Disabled", (
      <>{a.disabled.length > 0 && <Links items={a.disabled} />}{a.builtInDisabled.length > 0 && <span className="muted" title={linksText(a.builtInDisabled)}>{a.disabled.length ? "and " : ""}{a.builtInDisabled.length} Splunk ships disabled</span>}</>
    ), linksText([...a.disabled, ...a.builtInDisabled])),
  );
}

/** Workload management on the stacks built here: on or off, its pools (with how many objects
 * name each) and its rules in the order Splunk tries them. */
function workloadGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const here = new Set(row.built.map((i) => i.id));
  if (!here.size) return [];
  const { pools, rules } = workloadOf(catalog, here);
  const settings = row.built.map((i) => workloadSettings(i)).find(Boolean);
  if (!pools.length && !rules.length && !settings) return [];
  const named = new Map(pools.map((p) => [p.id, poolUsers(catalog, p).length]));
  const poolNote = (e: Entity) => ` · ${[poolText(e, settings), named.get(e.id) ? plural(named.get(e.id)!, "object") + " name it" : ""].filter(Boolean).join(" · ")}`;
  const ruleNote = (e: Entity) => ` · ${ruleAction(e)}${e.disabled ? " · disabled" : ""}`;
  return facts(
    settings?.enabled !== undefined && (settings.enabled
      ? fact("Workload management", "on")
      : rich("Workload management", <Status tone={pools.length ? "warning" : "good"}>off</Status>, "off")),
    settings?.categories && fact("Categories (CPU / memory)", Object.entries(settings.categories).map(([k, w]) => `${k} ${w.cpuWeight ?? "?"} / ${w.memWeight ?? "?"}`).join(", ")),
    pools.length > 0 && rich(`Pools (${pools.length})`, <Links items={pools} note={poolNote} />, pools.map((e) => `${e.name}${poolNote(e)}`).join(", ")),
    rules.length > 0 && rich(`Rules, in order (${rules.length})`, <Links items={rules} note={ruleNote} />, rules.map((e) => `${e.name}${ruleNote(e)}`).join(", ")),
  );
}

function summariesGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const s = summaries(catalog, row);
  if (!s.models.length && !s.summaries.length) return [];
  const note = (e: Entity) => {
    const p = props(e), size = num(p.sizeMB), done = num(p.completePercent);
    return ` · ${[size !== undefined && mb(size), s.leftBehind.has(e.id) ? "acceleration off: summary left on disk" : done !== undefined && `${Math.round(done)}% built`, p.suspended === true && "suspended"].filter(Boolean).join(", ")}`;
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
  const expired = (e: Entity) => ` · expired ${ageText(str(props(e).expiresAt) ?? "", builtAt)} (${str(props(e).expiresAt)?.slice(0, 10) ?? "?"})`;
  const ldapInUse = /ldap/i.test(a.method ?? "");
  const inUse = ldapInUse ? a.ldap : a.providers;
  return facts(
    fact("Sign-in", [a.method, inUse.length ? inUse.join(", ") : ""].filter(Boolean).join(": ")),
    !ldapInUse && a.ldap.length > 0 && fact(`LDAP ${a.ldap.length === 1 ? "strategy" : "strategies"}`, `${a.ldap.join(", ")}: set up, not in use (${a.method ?? "another method"} signs in)`),
    fact("Users", a.users.length || undefined),
    fact("Roles", a.roles.length || undefined),
    a.tokens.length > 0 && fact("Auth tokens", `${a.tokens.length}${a.neverExpire.length ? `, ${a.neverExpire.length} never expire` : ""}`),
    a.expired.length > 0 && rich(`Expired (${a.expired.length})`, <Links items={a.expired} note={expired} />,
      a.expired.map((e) => `${nameOf(e)}${expired(e)}`).join(", ")),
    a.expiring.length > 0 && rich(`Expiring within 30 days (${a.expiring.length})`, <Links items={a.expiring} note={expires} />,
      a.expiring.map((e) => `${nameOf(e)}${expires(e)}`).join(", ")),
    a.neverExpire.length > 0 && rich("Never expire", <Links items={a.neverExpire} />, linksText(a.neverExpire)),
  );
}

function exposureGroup(catalog: Catalog, row: ServerRow): Fact[] {
  const x = exposure(catalog, row);
  // Whether this server itself uses a certificate from Splunk's default authority.
  const cert = row.defaultCertSeenBy?.length
    ? rich("Default certificate", <Status tone="warning">in use: Splunk&apos;s own certificate authority</Status>, "in use: Splunk's own certificate authority") : undefined;
  if (!x.restDefinitions.length && !x.webRules.length && !x.endpoints.length) return cert ? [cert] : [];
  return facts(
    cert,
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
    added.length > 0 && rich(`Added (${c.added.length})`, <Links items={added} max={8} marks={false} note={(e) => ` · ${typeLabel(e.type)}`} />, linksText(added)),
    modified.length > 0 && rich(`Changed (${c.modified.length})`, <Links items={modified} max={8} marks={false} note={(e) => ` · ${typeLabel(e.type)}`} />, linksText(modified)),
    c.removed.length > 0 && fact(`Removed (${c.removed.length})`, c.removed.slice(0, 8).map((r) => `${r.name} (${typeLabel(r.type as Entity["type"])})`).join(", ") + (c.removed.length > 8 ? ", …" : "")),
    total > 0 && rich("More", <Link to="/changes">Open Changes</Link>, ""),
  );
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-");
const groupId = (title: string) => `server-group-${slug(title)}`;
const sectionId = (name: string) => `server-section-${slug(name)}`;

/** A signal or count at the top of the panel and the group it opens. A count only says how
 * much there is (shown after the signals, quieter). */
export interface Glance { label: string; value: number | string; group: string; tone?: "warning" | "critical"; count?: boolean }

const TONE_RANK = { critical: 0, warning: 1 } as const;

/** The server at a glance: what is wrong first, then what matters for its role, then how much
 * it has, each leading to its group. Zeroes are left out. */
export function serverGlance(row: ServerRow, { catalog, builtAt, all = [] }: Ctx): Glance[] {
  const s = searchStats(catalog, row);
  const access = accessStats(catalog, row, builtAt);
  const expiring = access.expiring.length, expired = access.expired.length;
  const worst = row.checks.some((c) => c.status === "critical") ? "critical" : "warning";
  const cluster = clusterInfo(row, all);
  const queues = blockedQueues(row);
  const queueTone = row.checks.find((c) => c.check === "queueBlocked")?.status === "critical" ? "critical" : "warning";
  const topQueue = queues.reduce<(typeof queues)[number] | undefined>((a, q) => (!a || q.share > a.share ? q : a), undefined);
  const sender = !row.built.length && row.roles.some((r) => FORWARDER_ROLES.includes(r));
  const phoned = row.objects.map((e) => e.type === "deploymentClient" ? str(((e.properties ?? {}) as Record<string, Record<string, unknown>>).observed?.lastPhoneHome) : undefined).find(Boolean);
  const license = licencePct(row);
  const skipShare = s.runs ? s.skipped / s.runs : 0;
  const hec = row.built.map((i) => (i.properties as Record<string, unknown> | undefined)?.httpEventCollector as HecInfo | undefined).find(Boolean);
  // Every reason HEC refused or failed a request, as the Monitoring Console counts HEC errors.
  const ht = hec?.totals;
  const hecErrors = ht ? (ht.errors ?? 0) + (ht.parserErrors ?? 0) + (ht.authFailures ?? 0) + (ht.toDisabled ?? 0) + (ht.incorrectUrl ?? 0) + (ht.oversized ?? 0) : 0;
  const hecBlocked = hec?.queue?.blockedSamples && hec.queue.samples ? hec.queue.blockedSamples / hec.queue.samples : 0;
  const hecFill = hec?.queue?.maxSizeKb && hec.queue.peakKb != null ? hec.queue.peakKb / hec.queue.maxSizeKb : 0;
  // HEC's counters are the stack's, summed over the servers that ran HEC.
  const hecIn = [shortWindow(hec?.usageWindow) && `in ${shortWindow(hec?.usageWindow)}`, (ht?.servers ?? 0) > 1 && `on ${ht!.servers} servers`].filter(Boolean).join(" ");
  // The cause behind most of them, where one is: a sender aimed at a disabled token, say.
  const hecMain = ht && hecErrors ? ([["to a disabled token", ht.toDisabled], ["failed authentication", ht.authFailures], ["to a wrong URL", ht.incorrectUrl], ["oversized", ht.oversized]] as [string, number | undefined][]).find(([, n]) => (n ?? 0) > hecErrors / 2) : undefined;
  const indexes = indexStats(catalog, row);
  const fullest = indexes.filter((x) => (x.capUsed ?? 0) >= 0.9).sort((a, b) => b.capUsed! - a.capUsed!)[0];
  const xs: (Glance | false | undefined)[] = [
    row.checks.length > 0 && { label: row.checks.length === 1 ? "finding" : "findings", value: row.checks.length, group: "Findings", tone: worst },
    // What matters on each kind of server: a forwarder's traffic, queues and check-ins; a
    // cluster peer's state; license use; skipped searches; HEC errors; an index near its cap.
    !!topQueue && { label: `blocked${queues.length > 1 ? ` (+${queues.length - 1} more)` : ""}`, value: queueText(topQueue), group: "Data", tone: queueTone },
    !!cluster?.peer?.status && { label: "cluster peer", value: cluster.peer.status, group: "Indexer cluster", tone: /^up$/i.test(cluster.peer.status) ? undefined : "critical" },
    cluster?.state?.replicationFactorMet === false && { label: "not met", value: "replication factor", group: "Indexer cluster", tone: "critical" },
    cluster?.state?.searchFactorMet === false && { label: "not met", value: "search factor", group: "Indexer cluster", tone: "critical" },
    license !== undefined && { label: licencePool(row) ? "of the pool's license quota" : "of license quota", value: `${license}%`, group: "License", tone: license >= 100 ? "critical" : license >= 90 ? "warning" : undefined },
    // A share of a few runs says little: the count, coloured only once there are enough runs.
    skipShare >= 0.05 && { label: `of ${s.runs.toLocaleString()} scheduled runs skipped`, value: s.skipped, group: "Searches", tone: s.runs >= SKIP_MIN_RUNS ? "warning" : undefined },
    hecErrors > 0 && { label: `${hecErrors === 1 ? "HEC error" : "HEC errors"}${hecIn ? ` ${hecIn}` : ""}${hecMain ? ` (${hecMain[1]!.toLocaleString()} ${hecMain[0]})` : ""}`, value: hecErrors, group: "HEC", tone: "warning" },
    // One HEC queue signal, toned as Data → HEC → Queue tones it: blocked first, then how full it got.
    hecBlocked > 0 && blockedTone(hecBlocked) ? { label: "HEC queue blocked", value: pctText(hecBlocked), group: "HEC", tone: blockedTone(hecBlocked) }
      : hecFill >= 0.8 ? { label: "HEC queue peak", value: pctText(hecFill), group: "HEC", tone: "warning" }
      : hecBlocked > 0 && { label: "HEC queue blocked", value: pctText(hecBlocked), group: "HEC" },
    !!fullest && { label: `of its size cap (${fullest.index.name})`, value: pctText(fullest.capUsed!), group: "Indexes", tone: "warning" },
    expired > 0 && { label: expired === 1 ? "auth token expired" : "auth tokens expired", value: expired, group: "Access", tone: "warning" },
    expiring > 0 && { label: expiring === 1 ? "auth token expiring" : "auth tokens expiring", value: expiring, group: "Access", tone: "warning" },
    !!cluster?.newerVersion && { label: `(cluster on ${cluster.newerVersion})`, value: row.version ?? "", group: "Identity", tone: "warning" },
    !!phoned && { label: "phoned home", value: ageText(phoned, builtAt), group: "Deployment", tone: isStale(row, builtAt) ? "warning" : undefined },
    sender && row.kbReceived24h !== undefined && { label: "sent in 24 h", value: kbText(row.kbReceived24h), group: "Data" },
    cluster?.peer?.buckets !== undefined && { label: "buckets", value: cluster.peer.buckets, group: "Indexer cluster" },
    { label: "indexes", value: indexes.length, group: "Indexes", count: true },
    { label: "inputs", value: row.inputCount ?? 0, group: "Inputs", count: true },
    { label: "HEC tokens", value: row.hecTokenCount ?? 0, group: "HEC", count: true },
    { label: "searches", value: s.scheduled.length + s.correlation.length, group: "Searches", count: true },
    { label: "apps", value: appStats(catalog, row).all.length, group: "Apps", count: true },
  ];
  const rank = (g: Glance) => (g.tone ? TONE_RANK[g.tone] : g.count ? 3 : 2);
  return xs.filter((x): x is Glance => !!x && (typeof x.value === "string" ? x.value !== "" : x.value > 0))
    .map((g, i) => ({ g, i })).sort((a, b) => rank(a.g) - rank(b.g) || a.i - b.i).map(({ g }) => g);
}

/** A finding's message without a lead that repeats its title ("splunkd's health report: …"). */
export function findingText(title: string, message: string): string {
  const norm = (x: string) => x.toLowerCase().replace(/'s\b/g, "").replace(/[^a-z0-9]+/g, " ").trim();
  const m = /^([^:]{3,60}):\s+(.+)$/s.exec(message);
  return m && norm(m[1]) === norm(title) ? m[2] : message;
}
const STATUS_RANK: Record<string, number> = { critical: 0, warning: 1 };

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

/** Scroll to an element, then put focus on it (or its first button) without scrolling again. */
function goTo(id: string) {
  requestAnimationFrame(() => {
    const el = document.getElementById(id);
    if (!el) return;
    // Clear of the menu bar: the panel's scroll-padding-top follows its height (see ServerPanel).
    const still = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
    el.scrollIntoView({ block: "start", behavior: still ? "auto" : "smooth" });
    (el.querySelector<HTMLElement>("h3[tabindex], h4 button") ?? el).focus({ preventScroll: true });
    // The menu bar gains the server's name once the heading has scrolled away, which moves the
    // target while it scrolls: once settled, put it just below the bar.
    const panel = el.closest<HTMLElement>(".server-panel"), bar = panel?.querySelector<HTMLElement>(".server-panel-jump");
    if (!panel || !bar) return;
    // Without smooth scrolling the scroll-padding (which counts the name row) already lands it.
    if (still) return;
    let done = false;
    // The reader scrolling meanwhile wins: no correction then.
    const INPUT = ["wheel", "touchstart", "pointerdown", "keydown"] as const;
    const cancel = () => { done = true; };
    INPUT.forEach((t) => panel.addEventListener(t, cancel, { once: true, passive: true }));
    const settle = () => {
      INPUT.forEach((t) => panel.removeEventListener(t, cancel));
      if (done) return;
      done = true;
      const below = getComputedStyle(bar).position === "sticky" ? bar.getBoundingClientRect().bottom : panel.getBoundingClientRect().top;
      const off = el.getBoundingClientRect().top - below - 8;
      // Only the name row's worth: anything more is not this effect.
      if (Math.abs(off) > 2 && Math.abs(off) <= NAME_ROW + 16) panel.scrollTop += off;
    };
    panel.addEventListener("scrollend", settle, { once: true });
    setTimeout(settle, 900);
  });
}

/** The most servers each part of the "Compare with" list names. */
const COMPARE_MAX = 500;

export function ServerPanel({ row, all, compareWith, ctx, maximised, group, section, onMaximise, onCompare, onClose }: {
  row: ServerRow;
  /** Every server, to pick one to compare with. */
  all: ServerRow[];
  compareWith?: ServerRow;
  ctx: Ctx;
  /** Over the whole page (the facts in columns), not a panel on the side. */
  maximised: boolean;
  /** The group to open and go to (from the address). */
  group?: string;
  /** The section page shown (from the address, sec=); the overview when none. */
  section?: string;
  onMaximise: (on: boolean) => void;
  onCompare: (key: string | null) => void; onClose: () => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  const { catalog, stackName, builtAt } = ctx;
  const groups = useMemo(() => serverGroups(row, { catalog, stackName, builtAt, all }), [row, catalog, stackName, builtAt, all]);
  const groupsB = useMemo(() => (compareWith ? serverGroups(compareWith, { catalog, stackName, builtAt, all }) : []), [compareWith, catalog, stackName, builtAt, all]);
  const glance = useMemo(() => serverGlance(row, { catalog, stackName, builtAt, all }), [row, catalog, stackName, builtAt, all]);
  const wide = maximised || !!compareWith;
  // On a phone (or maximised) the panel covers the page: it is then a modal dialog, and Tab
  // stays inside it rather than moving to controls hidden behind it.
  const phone = useNarrow("(max-width: 480px)");
  const covers = wide || phone;
  const panel = useRef<HTMLElement>(null);
  // What the reader folded or opened is kept; groups opened by going to them are not.
  const [folds, setFolds] = useState<Record<string, boolean>>(loadFolds);
  const [opened, setOpened] = useState<Record<string, boolean>>(() => (group && GROUP_ORDER.includes(group) ? { [group]: false } : {}));
  // Each section is a page of its own, so its groups start open.
  const isFolded = (t: string) => opened[t] ?? folds[t] ?? false;
  const setFold = (patch: Record<string, boolean>) => {
    setOpened((o) => Object.fromEntries(Object.entries(o).filter(([t]) => !(t in patch))));
    setFolds((f) => { const n = { ...f, ...patch }; saveFolds(n); return n; });
  };
  const openForNow = (titles: string[]) => setOpened((o) => ({ ...o, ...Object.fromEntries(titles.map((t) => [t, false])) }));
  // The panel takes focus when a server is chosen (or goes to the group the address names);
  // Escape closes it and focus goes back to the server's name in the table.
  useEffect(() => {
    setOpened(group && GROUP_ORDER.includes(group) ? { [group]: false } : {});
    shown.current = page.name; lastGroup.current = group;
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
  // "Open lineage" goes to an object of the server that has a Lineage tab: the forwarder or
  // splunkServer object usually has none (the entity page would then show its Overview), while
  // its host and deployment client objects do. The same test as the entity page's; until the
  // flow index is ready, hosts and deployment clients are taken to have lineage.
  const flow = useFlow(catalog);
  const hasLineage = (e: Entity) => Boolean(e.lineage) || (flow ? Boolean(flow.up.count(e.id) || flow.down.count(e.id)) : e.type === "host" || e.type === "deploymentClient");
  const lineageRank = (e: Entity) => (e.type === "host" ? 0 : e.type === "deploymentClient" ? 1 : e.type === "forwarder" || e.type === "splunkServer" ? 2 : 3);
  const withLineage = [...row.objects].sort((x, y) => lineageRank(x) - lineageRank(y)).find(hasLineage);
  // The text search finds a finding by the name of the object it is on (often the short host
  // name), not by the row's display name (often the full domain name). A stack's own object
  // is named after the stack, which would match every finding in it, so the server's own
  // objects come first; with none, the short host name (findings about the server name it).
  const ownCheck = row.checks.find((c) => c.on.type !== "instance")?.on;
  const findQ = ownCheck ? ownCheck.displayName || ownCheck.name
    : /^\d+(\.\d+){3}$/.test(row.name) ? row.name : row.name.split(".")[0];
  const [params] = useSearchParams();
  /** The address of a section page (and a group on it). */
  const pageHref = (name: string, grp?: string) => {
    const next = new URLSearchParams(params);
    if (name === SECTIONS[0][0]) next.delete("sec"); else next.set("sec", sectionParam(name));
    if (grp) next.set("grp", grp); else next.delete("grp");
    return { search: `?${next}` };
  };
  const download = (kind: "json" | "csv") => {
    const x = serverExport(row, groups, ctx);
    downloadText(fileName(row, kind), kind === "json" ? x.json : x.csv, kind === "json" ? "application/json" : "text/csv");
  };
  // Servers to compare with: those sharing a role first. Worked out once per server (not on
  // every render), and at most COMPARE_MAX of each listed: tens of thousands of forwarders
  // would make the list itself the slowest thing on the page.
  const compareKey = compareWith?.key;
  const choices = useMemo(() => {
    const roles = new Set(row.roles);
    const same: ServerRow[] = [], other: ServerRow[] = [];
    for (const r of all) {
      if (r.key === row.key) continue;
      (r.roles.some((x) => roles.has(x)) ? same : other).push(r);
    }
    const cap = (list: ServerRow[]) => {
      const shown = list.slice(0, COMPARE_MAX);
      const chosen = compareKey ? list.find((r) => r.key === compareKey) : undefined;
      if (chosen && !shown.includes(chosen)) shown.push(chosen);
      return { shown, more: Math.max(0, list.length - shown.length) };
    };
    return { same: cap(same), other: cap(other) };
  }, [all, row, compareKey]);
  const sections = SECTIONS.map(([name, titles]) => ({
    name, groups: groups.filter(([t]) => titles.includes(t)), missing: titles.filter((t) => !groups.some(([x]) => x === t)),
  }));
  const pages = sections.filter((x) => x.name === SECTIONS[0][0] || x.groups.length);
  // The page the address names, else the one its group is on, else the overview.
  const page = pages.find((x) => sectionParam(x.name) === section)
    ?? pages.find((x) => group && x.name === sectionOf(group)) ?? pages[0];
  const pageAt = pages.indexOf(page);
  const overview = page === pages[0];
  // The worst tone on each page (its signals at a glance; the overview, its findings), so the
  // menu says where the problems are.
  const pageTone = (name: string): "critical" | "warning" | undefined => {
    const ts = glance.filter((g) => g.tone && (g.group === "Findings" ? SECTIONS[0][0] : sectionOf(g.group)) === name).map((g) => g.tone);
    return ts.includes("critical") ? "critical" : ts.includes("warning") ? "warning" : undefined;
  };
  const findings = [...row.checks].sort((a, b) => (STATUS_RANK[a.status] ?? 2) - (STATUS_RANK[b.status] ?? 2));
  const allFolded = page.groups.length > 0 && page.groups.every(([t]) => isFolded(t));
  // Maximised: the groups without a table go in columns; three whole ones or fewer, a grid column each.
  const whole = page.groups.filter(([, fs]) => !fs.some((f) => f.wide));
  // By rendered size, not fact count (a list of eleven links is one fact): about 45 characters a line.
  const weight = (fs: Fact[]) => fs.reduce((n, f) => n + Math.max(1, Math.ceil(f.text.length / 45)), 0);
  const weights = whole.map(([, fs]) => weight(fs));
  const few = wide && whole.length <= 3 && weights.every((w) => w <= 24) && Math.max(...weights) <= 2.5 * Math.min(...weights);
  // The panel keeps what gets focus (by Tab too) clear of the menu bar that stays at its top.
  useEffect(() => {
    const panel = heading.current?.closest<HTMLElement>(".server-panel");
    const bar = panel?.querySelector<HTMLElement>(".server-panel-jump");
    if (!panel || !bar || typeof ResizeObserver === "undefined") return;
    // A jump scrolls the heading away, and then the bar gains the name row: count it in already.
    const set = () => {
      const named = bar.classList.contains("server-panel-jump-named");
      panel.style.setProperty("--jump-h", `${getComputedStyle(bar).position === "sticky" ? bar.offsetHeight + (named ? 0 : NAME_ROW) + 8 : 8}px`);
    };
    const ro = new ResizeObserver(set);
    ro.observe(bar); set();
    return () => ro.disconnect();
  }, [row.key, compareWith]);
  // Once the heading has scrolled away, the bar that stays in view names the server.
  const [headGone, setHeadGone] = useState(false);
  useEffect(() => {
    const h = heading.current, root = h?.closest(".server-panel");
    if (!h || !root || typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver(([e]) => setHeadGone(!e.isIntersecting), { root, threshold: 0 });
    io.observe(h);
    return () => io.disconnect();
  }, [row.key, compareWith]);
  // On going to another page: to its group if the address names one, else to its heading.
  const shown = useRef(page.name);
  useEffect(() => {
    if (shown.current === page.name) return;
    shown.current = page.name;
    if (group && GROUP_ORDER.includes(group) && sectionOf(group) === page.name) { openForNow([group]); goTo(groupId(group)); }
    else requestAnimationFrame(() => {
      // To the top of the page, with focus on its tab in the menu.
      const tab = document.querySelector<HTMLElement>('.server-panel-pages [aria-current="page"]');
      tab?.closest(".server-panel-jump")?.scrollIntoView({ block: "start" });
      tab?.focus({ preventScroll: true });
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page.name]);
  // Another group on the same page.
  const lastGroup = useRef(group);
  useEffect(() => {
    if (lastGroup.current === group) return;
    lastGroup.current = group;
    if (group && GROUP_ORDER.includes(group) && sectionOf(group) === page.name) { openForNow([group]); goTo(groupId(group)); }
    else if (group === "Findings") goTo("server-group-findings");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [group]);
  return (
    <>
      {!wide && <div className="server-panel-backdrop" aria-hidden="true" onClick={close} />}
      <aside ref={panel} className={`server-panel${wide ? " server-panel-max" : ""}`} aria-labelledby="server-panel-title"
        role={covers ? "dialog" : undefined} aria-modal={covers || undefined}
        onKeyDown={(e) => { if (covers && e.key === "Tab" && panel.current) trapTab(e, panel.current); }}>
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
          <HealthLabel row={row} long /> <RoleTags roles={row.roles} />
        </p>
        {isStale(row, builtAt) && (
          <p className="server-panel-stale" role="note">
            <Status tone="warning">Not seen in the 24 hours before the build</Status>: last seen {ageText(row.lastSeen!, builtAt)}, so what follows may be out of date.
          </p>
        )}
        <p className="server-panel-links small">
          {[
            withLineage ? <Link key="lineage" to={`${entityPath(withLineage.id)}?tab=lineage`}>Open lineage</Link>
              : main && <Link key="lineage" to={entityPath(main.id)}>Open its page</Link>,
            row.checks.length > 0 && <Link key="findings" to={`/findings?q=${encodeURIComponent(findQ)}`}>Show its findings</Link>,
            <button key="json" type="button" className="link-btn" onClick={() => download("json")}>Download JSON</button>,
            <button key="csv" type="button" className="link-btn" onClick={() => download("csv")}>Download CSV</button>,
          ].filter(Boolean).map((x) => <span key={(x as ReactElement).key} className="sep-item">{x}</span>)}
          <label className="server-compare-pick">
            Compare with{" "}
            <select value={compareWith?.key ?? ""} onChange={(e) => onCompare(e.target.value || null)}>
              <option value="">—</option>
              {choices.same.shown.length > 0 && (
                <optgroup label="Sharing a role">
                  {byLabel(choices.same.shown, (r) => r.name).map((r) => <option key={r.key} value={r.key}>{r.name}</option>)}
                  {choices.same.more > 0 && <option disabled value="">…and {choices.same.more.toLocaleString()} more (not listed)</option>}
                </optgroup>
              )}
              {choices.other.shown.length > 0 && (
                <optgroup label="Other servers">
                  {byLabel(choices.other.shown, (r) => r.name).map((r) => <option key={r.key} value={r.key}>{r.name}</option>)}
                  {choices.other.more > 0 && <option disabled value="">…and {choices.other.more.toLocaleString()} more (not listed)</option>}
                </optgroup>
              )}
            </select>
          </label>
        </p>
        {compareWith ? (
          <ServerCompare a={row} b={compareWith} groupsA={groups} groupsB={groupsB} />
        ) : (
          <>
            {glance.length > 0 && (
              <ul className="server-glance" aria-label="At a glance">
                {glance.map((g, i) => (
                  <li key={`${g.group}:${g.label}:${i}`}>
                    <Link className={`server-glance-item${g.tone ? ` server-glance-${g.tone}` : ""}${g.count ? " server-glance-count" : ""}`} to={pageHref(sectionOf(g.group), g.group)}
                      onClick={() => { if (g.group === group) { if (g.group === "Findings") goTo("server-group-findings"); else { openForNow([g.group]); goTo(groupId(g.group)); } } }}>
                      {g.tone && <span className="visually-hidden">{g.tone === "critical" ? "Critical: " : "Warning: "}</span>}
                      <strong>{g.value.toLocaleString()}</strong> {g.label}
                    </Link>
                  </li>
                ))}
              </ul>
            )}
            <nav className={`server-panel-jump${headGone ? " server-panel-jump-named" : ""}`} aria-label="Server sections">
              {headGone && <span className="server-panel-jump-name" aria-hidden="true">{row.name}</span>}
              <ul className="tabs server-panel-pages" onFocus={(e) => e.target.scrollIntoView?.({ block: "nearest", inline: "nearest" })}>
                {pages.map((x) => {
                  const t = pageTone(x.name);
                  return (
                    <li key={x.name}>
                      <Link className={`tab${x === page ? " tab-active" : ""}`} to={pageHref(x.name)} aria-current={x === page ? "page" : undefined}>
                        {x.name}
                        {x.name === SECTIONS[0][0] && row.checks.length > 0 && <span className="server-page-count"> {row.checks.length}<span className="visually-hidden"> {row.checks.length === 1 ? "finding" : "findings"}</span></span>}
                        {t && <><span className={`server-page-flag server-page-flag-${t}`} aria-hidden="true" /><span className="visually-hidden"> ({t === "critical" ? "has critical problems" : "has warnings"})</span></>}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </nav>
            <div className="server-panel-tools small">
                <GroupPicker pages={pages} pageHref={pageHref} />
                {page.groups.length > 1 && (
                  <button type="button" className="link-btn server-panel-fold" onClick={() => setFold(Object.fromEntries(page.groups.map(([t]) => [t, !allFolded])))}>
                    {allFolded ? "Unfold all" : "Fold all"}
                  </button>
                )}
            </div>
            <section id={sectionId(page.name)} className="server-section" aria-labelledby={`${sectionId(page.name)}-title`}>
              <h3 id={`${sectionId(page.name)}-title`} className="visually-hidden">
                {page.name}<span className="visually-hidden">, page {pageAt + 1} of {pages.length}</span>
              </h3>
              {overview && (
                <>
                  <h4 id="server-group-findings" className="server-block-title" tabIndex={-1}>Findings</h4>
                  {findings.length ? (
                    <ul className="plain-list server-findings">
                      {findings.map((c, i) => {
                        const title = CHECK_TITLES[c.check] ?? c.check;
                        return (
                          <li key={i} className="server-finding">
                            <span className={`status-label status-${tone(c.status)}`}>{HEALTH_LABEL[c.status] ?? c.status}</span>{" "}
                            <strong>{title}</strong>: {findingText(title, c.message)}
                            <span className="muted small server-finding-on">on <Link to={entityPath(c.on.id)}>{typeLabel(c.on.type)}</Link></span>
                          </li>
                        );
                      })}
                    </ul>
                  ) : <p className="muted">None.</p>}
                </>
              )}
              {page.groups.length > 0 && (
                <div className={`server-panel-groups${few ? " server-panel-groups-grid" : ""}`} style={wide ? (few ? { "--n": Math.max(1, whole.length) } as React.CSSProperties : { columnCount: Math.max(1, Math.min(3, whole.length)) }) : undefined}>
                  {/* Maximised, in columns: groups with a table go after the rest, so they do not split the columns. */}
                  {(wide ? [...page.groups.filter(([, fs]) => !fs.some((f) => f.wide)), ...page.groups.filter(([, fs]) => fs.some((f) => f.wide))] : page.groups).map(([title, fs]) => {
                    const folded = isFolded(title);
                    return (
                      <div key={title} id={groupId(title)} className={`server-group${fs.some((f) => f.wide) ? " server-group-wide" : fs.length > LONG_GROUP ? " server-group-long" : ""}`}>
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
              {page.missing.length > 0 && <p className="muted small server-missing">Nothing in this catalog for {page.missing.join(", ")}.</p>}
              {overview && sections.some((x) => !x.groups.length) && (
                <p className="muted small server-missing">
                  Not known for this server: {sections.filter((x) => !x.groups.length).map((x) => x.name).join(", ")}.
                  {!row.built.length && " A build on this server (or the stack it reports to) would show more."}
                </p>
              )}
            </section>
            {overview && row.objects.length > 0 && <h3 className="server-block-title">In the catalog</h3>}
            {overview && <ul className="plain-list">
              {objectsByType(row.objects).map((g) => (
                <li key={g.type}>
                  <Link to={entityPath(g.first.id)}>{typeLabel(g.type)}</Link>
                  {g.instances.length > 0 && <span className="muted"> · {g.instances.length === 1 ? stackName(g.instances[0]) : <span title={g.instances.map(stackName).join(", ")}>{plural(g.instances.length, "stack")}</span>}</span>}
                </li>
              ))}
            </ul>}
            {pages.length > 1 && (
              <nav className="server-page-steps small" aria-label="Previous and next section">
                {pageAt > 0 && <Link to={pageHref(pages[pageAt - 1].name)}><span aria-hidden="true">← </span>{pages[pageAt - 1].name}</Link>}
                {pageAt < pages.length - 1 && <Link className="server-page-next" to={pageHref(pages[pageAt + 1].name)}>{pages[pageAt + 1].name}<span aria-hidden="true"> →</span></Link>}
              </nav>
            )}
          </>
        )}
      </aside>
    </>
  );
}

/** Go to any group, on whichever page it is. Arrow keys only move the choice (a select must
 * not navigate while it is browsed); Enter, or a choice made with the pointer, goes. */
function GroupPicker({ pages, pageHref }: { pages: { name: string; groups: Group[] }[]; pageHref: (name: string, grp?: string) => { search: string } }) {
  const navigate = useNavigate();
  const [choice, setChoice] = useState("");
  const keyboard = useRef(false);
  const go = (t: string) => { if (!t) return; setChoice(""); keyboard.current = false; navigate(pageHref(sectionOf(t), t)); };
  // Moving through the closed select with keys changes it at each step: that only chooses, and
  // Enter or Go goes. A pick with the pointer, or from the list opened with Space, Alt+Down or
  // F4, goes at once.
  const MAC = typeof navigator !== "undefined" && /Mac/.test(navigator.platform);
  const STEP = /^(Arrow(Up|Down|Left|Right)|Home|End|Page(Up|Down))$/;
  return (
    <form className="server-group-picker" onSubmit={(e) => { e.preventDefault(); go(choice); }}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) { setChoice(""); keyboard.current = false; } }}>
      <select aria-label="Go to group" value={choice}
        onFocus={() => { keyboard.current = false; }}
        onPointerDown={() => { keyboard.current = false; }}
        onKeyDown={(e) => {
          if (e.key === "Enter") { e.preventDefault(); go(choice); return; }
          if (e.key === " " || e.key === "F4" || e.altKey) keyboard.current = false;
          // On a Mac the up and down arrows open the list (a pick there goes at once).
          else if ((STEP.test(e.key) && !(MAC && /^Arrow(Up|Down)$/.test(e.key))) || (e.key.length === 1 && !e.ctrlKey && !e.metaKey)) keyboard.current = true;
        }}
        onChange={(e) => { setChoice(e.target.value); if (!keyboard.current) go(e.target.value); }}>
        <option value="">Go to group…</option>
        {pages.filter((x) => x.groups.length).map((x) => (
          <optgroup key={x.name} label={x.name}>{x.groups.map(([t]) => <option key={t} value={t}>{t}</option>)}</optgroup>
        ))}
      </select>
      <button type="submit" className="link-btn" disabled={!choice}>Go</button>
    </form>
  );
}

/** Two servers side by side, fact by fact; the rows where they differ are marked, or shown alone. */
export function ServerCompare({ a, b, groupsA, groupsB }: { a: ServerRow; b: ServerRow; groupsA: Group[]; groupsB: Group[] }) {
  const [onlyDiff, setOnlyDiff] = useState(false);
  const titles = GROUP_ORDER.filter((t) => groupsA.some(([x]) => x === t) || groupsB.some(([x]) => x === t));
  // "File monitor (3)" on one and "File monitor (2)" on the other are the same row.
  const bare = (gs: Group[]): Group[] => gs.map(([t, fs]) => [t, fs.map((f) => ({ ...f, label: f.label.replace(/ \([\d,]+(?:, [^)]*)?\)$/, "") }))]);
  const get = (gs: Group[], t: string) => bare(gs).find(([x]) => x === t)?.[1] ?? [];
  let differ = 0, oneSide = 0;
  const sections = titles.map((t) => {
    const fa = get(groupsA, t), fb = get(groupsB, t);
    const labels = [...fa.map((f) => f.label), ...fb.map((f) => f.label).filter((l) => !fa.some((f) => f.label === l))].filter((l) => l !== "More");
    const rows = labels.map((l) => {
      const x = fa.find((f) => f.label === l), y = fb.find((f) => f.label === l);
      const same = (x?.text ?? "") === (y?.text ?? "");
      // Known on one server only: not applicable on the other, not a difference in value.
      const one = !same && (!x || !y);
      if (one) oneSide++; else if (!same) differ++;
      return { l, x, y, same, one };
    });
    return { t, rows: onlyDiff ? rows.filter((r) => !r.same) : rows };
  }).filter((s) => s.rows.length);
  return (
    <div className="server-compare">
      <p className="server-compare-head">
        <span className="muted">{plural(differ, "fact")} differ{differ === 1 ? "s" : ""}{onlyDiff ? "" : " (marked)"}{oneSide > 0 && `; ${plural(oneSide, "more")} known on one server only`}.</span>
        <label className="server-compare-only"><input type="checkbox" checked={onlyDiff} onChange={(e) => setOnlyDiff(e.target.checked)} /> Differences only</label>
      </p>
      <table className="mini-table server-compare-table"><caption className="visually-hidden">{`${a.name} compared with ${b.name}`}</caption>
        <thead><tr><th>Fact</th><th>{a.name}</th><th>{b.name}</th></tr></thead>
        {sections.map(({ t, rows }) => (
          <tbody key={t}>
            <tr className="server-compare-group"><th colSpan={3}>{t}</th></tr>
            {rows.map(({ l, x, y, same, one }) => (
              <tr key={l} className={same ? undefined : one ? "server-compare-missing" : "server-compare-differs"}>
                <th scope="row">{!same && <span className="visually-hidden">{one ? "On one server only: " : "Differs: "}</span>}{l}</th>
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
