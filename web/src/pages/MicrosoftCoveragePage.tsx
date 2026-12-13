import { Fragment, useMemo, useRef, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useCatalog } from "../lib/CatalogContext";
import { DataTable } from "../components/DataTable";
import { StackTag } from "../components/StackTag";
import { StatTile, StatTiles } from "../components/StatTile";
import { Meter } from "../components/Meter";
import { LazyDetails } from "../components/LazyDetails";
import { entityPath, searchPath } from "../lib/routes";
import { useUrlState } from "../lib/urlState";
import { oneOf } from "../lib/params";
import { downloadText, toCsv } from "../lib/health";
import { jumpTo } from "../lib/motion";
import { onTabKeys } from "../lib/tabKeys";
import { usePrinting } from "../lib/printing";
import {
  MS_GROUPS, MS_ISSUE, MS_PRIORITY, MS_STATE, gapOrder, isCollecting, microsoftCoverage, msAddOns, msCounts, msReport,
  msRetired, msScore, msSubscriptions, msTenants, tenantCoverage,
  type MsGroup, type MsLogRow, type MsPart, type MsPriority, type MsState, type MsTenantRow,
} from "../lib/microsoftCoverage";
import { HUB_ISSUE, HUB_STATE, eventHubCoverage, hubCounts, type HubRow } from "../lib/eventHubCoverage";

const STATES = ["all", "collected", "partly", "notReaching", "missing", "issues"] as const;
type StateFilter = (typeof STATES)[number];
const VIEWS = ["logs", "tenants", "hubs", "subscriptions", "addons"] as const;
type View = (typeof VIEWS)[number];
const TONE_CLASS = { good: "status-good", warning: "status-warning", critical: "status-critical" } as const;
const TONE_ICON = { good: "✓", warning: "!", critical: "✕" } as const;
const PART_ICON: Record<MsPart["state"], string> = { read: "✓", notRead: "!", absent: "✕" };
const PART_WORD: Record<MsPart["state"], string> = { read: "sent and read", notRead: "sent, not read", absent: "not sent" };
/** Group headings: "Azure" next to "Azure subscriptions" reads as the same thing. */
const GROUP_TITLE: Record<MsGroup, string> = { "Entra ID": "Entra ID", "Microsoft 365": "Microsoft 365", Defender: "Defender", Azure: "Azure resources" };
const FILTER_TEXT: Record<Exclude<StateFilter, "all">, string> = {
  collected: "collected",
  partly: "partly collected",
  notReaching: "not reaching Splunk, or whose input is disabled",
  missing: "not collected",
  issues: "collected with problems",
};
const SEVERITY_ORDER = { critical: 0, warning: 1, good: 2 } as const;
const STATE_ORDER: Record<MsState, number> = { missing: 0, notRead: 1, disabled: 2, partly: 3, collected: 4 };

const matches = (r: MsLogRow, s: StateFilter) =>
  s === "all" || (s === "issues" ? r.issues.length > 0 : s === "notReaching" ? r.state === "notRead" || r.state === "disabled" : r.state === s);

function StateLabel({ state }: { state: MsState }) {
  const s = MS_STATE[state];
  return <span className={`status-label ${TONE_CLASS[s.tone]}`}>{s.icon} {s.label}</span>;
}

/** Priority is not a status: a neutral chip, never a status colour. */
function PriorityChip({ p }: { p: MsPriority }) {
  return <span className="chip ms-priority" title={`How much detections and investigations rely on it: ${MS_PRIORITY[p].label}`}><span className="chip-kind">priority</span>{MS_PRIORITY[p].label.toLowerCase()}</span>;
}

const name = (e: { displayName?: string | null; name: string }) => e.displayName ?? e.name;
const fmt = (n: number) => (n >= 100 ? Math.round(n).toLocaleString() : n.toFixed(n < 10 ? 1 : 0));
const ago = (builtAt: string, latest: string) => {
  const h = Math.max(0, Math.floor((Date.parse(builtAt) - Date.parse(latest)) / 3600_000));
  return h < 48 ? `${h} h` : `${Math.floor(h / 24)} days`;
};

/** Issues as one labelled line each; the explanation and fix open on demand (and in print). */
function IssueList({ issues, fix }: { issues: { label: string; tone: "warning" | "critical"; message: string }[]; fix?: string }) {
  if (!issues.length && !fix) return <span className="muted cell-empty">—</span>;
  return (
    <div className="small ms-todo">
      {issues.map((i) => (
        <LazyDetails key={i.label + i.message} className="ms-issue" summary={<span className={`status-label ${TONE_CLASS[i.tone]}`}>{TONE_ICON[i.tone]} {i.label}</span>}>
          {() => <p className="ms-issue-text">{i.message}</p>}
        </LazyDetails>
      ))}
      {fix && <p className="ms-issue-text">{fix}</p>}
    </div>
  );
}

function Via({ r }: { r: MsLogRow }) {
  if (!r.inputs.length && !r.categories.length) return <span className="muted cell-empty">—</span>;
  return (
    <ul className="plain-list small">
      {r.inputs.map((i) => (
        <li key={i.id}>
          <Link to={entityPath(i.id)}>{i.name.replace(/^[^:]+:\/\//, "")}</Link>
          {i.disabled && <span className="muted"> (disabled)</span>}
          <StackTag instance={i.instance} />
        </li>
      ))}
      {r.categories.map((c) => {
        const resource = String((c.entity.properties as { resource?: string } | undefined)?.resource ?? "");
        return (
          <li key={c.entity.id} title={`Diagnostic category of ${resource}: ${c.status}`}>
            <span aria-hidden="true">{c.read ? "✓" : "!"} </span>
            <Link to={entityPath(c.entity.id)}>{c.name}</Link>
            <span className="muted"> ({resource}{c.read ? "" : `: ${c.status.toLowerCase()}`})</span>
          </li>
        );
      })}
    </ul>
  );
}

function Parts({ parts }: { parts: MsPart[] }) {
  if (!parts.length) return null;
  const read = parts.filter((p) => p.state === "read").length;
  const one = parts.length === 1;
  const kind = parts[0].kind === "category" ? (one ? "category" : "categories") : (one ? "content type" : "content types");
  return (
    <div className="small">
      <span className="muted">{read} of {parts.length} {kind}:</span>{" "}
      <span className="chips">{parts.map((p) => <span key={p.name} className="chip" title={`${p.name}: ${PART_WORD[p.state]}`}><span aria-hidden="true">{PART_ICON[p.state]} </span>{p.name}<span className="visually-hidden">: {PART_WORD[p.state]}</span></span>)}</span>
    </div>
  );
}

function Landing({ r }: { r: MsLogRow }) {
  if (!r.sourcetypes.length && !r.indexes.length) return <span className="muted cell-empty">—</span>;
  return (
    <span>
      <span className="chips">{r.sourcetypes.map((s) => <code key={s} className="chip">{s}</code>)}</span>
      {r.indexes.length > 0 && <div className="small muted">index {r.indexes.join(", ")}{r.retentionDays !== undefined && <>, kept {Math.round(r.retentionDays)} days</>}</div>}
      {r.dataModels.length > 0 && <div className="small muted">CIM: {r.dataModels.join(", ")}</div>}
    </span>
  );
}

function DataSeen({ r, builtAt }: { r: MsLogRow; builtAt: string }) {
  if (r.events === undefined && !r.latest) return <span className="muted small cell-empty">not measured</span>;
  return (
    <span className="small">
      {r.perDay !== undefined ? <>{fmt(r.perDay)} a day</> : <>{(r.events ?? 0).toLocaleString()} events</>}
      {r.mbPerDay !== undefined && <div className="muted">{fmt(r.mbPerDay)} MB a day</div>}
      {r.latest && <div className="muted">latest {ago(builtAt, r.latest)} before the build</div>}
      {r.delaySecs !== undefined && <div className="muted">arrives {r.delaySecs < 120 ? `${r.delaySecs} s` : `${Math.round(r.delaySecs / 60)} min`} late</div>}
    </span>
  );
}

function Searches({ r }: { r: MsLogRow }) {
  const blocked = !isCollecting(r.state) && r.needing.length > 0;
  if (blocked) {
    return (
      <span className="small">
        <span className="status-label status-critical">✕ {r.needing.length} detection{r.needing.length === 1 ? " needs" : "s need"} it</span>
        <ul className="plain-list">
          {r.needing.slice(0, 3).map((d) => <li key={d.id}><Link to={`${entityPath(d.id)}?tab=lineage`}>{name(d)}</Link></li>)}
          {r.needing.length > 3 && <li><Link to="/coverage">and {r.needing.length - 3} more (Coverage)</Link></li>}
        </ul>
      </span>
    );
  }
  if (!r.sourcetypes.length) return <span className="muted cell-empty">—</span>;
  if (!r.searches.length) return <span className="muted small">No search reads it{r.needing.length ? `; ${r.needing.length} detection${r.needing.length === 1 ? " names" : "s name"} it` : ""}</span>;
  const shown = r.searches.slice(0, 3);
  return (
    <span className="small">
      {r.searches.length} search{r.searches.length === 1 ? "" : "es"}{r.detections ? `, ${r.detections} detection${r.detections === 1 ? "" : "s"}` : ""}
      <ul className="plain-list">
        {shown.map((s) => <li key={s.id}><Link to={entityPath(s.id)}>{name(s)}</Link></li>)}
        {r.searches.length > shown.length && <li className="muted">and {r.searches.length - shown.length} more</li>}
      </ul>
      {r.sharedSourcetype && <span className="muted" title="Every log an Event Hub input reads has the same sourcetype">Shared Event Hub sourcetype: some may be for other logs.</span>}
    </span>
  );
}

/** The most important first, then "+N more" (all in the title and the CSV). */
function LogChips({ rows, max = 6 }: { rows: MsLogRow[]; max?: number }) {
  if (!rows.length) return <span className="muted cell-empty">—</span>;
  const shown = rows.slice(0, max);
  return (
    <span className="chips">
      {shown.map((r) => <span key={r.log.id} className="chip" title={`${r.log.group}: ${MS_STATE[r.state].label}; priority ${MS_PRIORITY[r.log.priority].label}`}><span aria-hidden="true">{MS_STATE[r.state].icon} </span>{r.log.name}</span>)}
      {rows.length > max && <span className="muted small" title={rows.slice(max).map((r) => r.log.name).join(", ")}>+{rows.length - max} more</span>}
    </span>
  );
}

/** Each tenant's coverage of the key logs: one row a tenant, its gaps named, worst first. */
function TenantTable({ rows, onPick }: { rows: MsTenantRow[]; onPick: (tenantId: string) => void }) {
  return (
    <section>
      <h2>Tenant coverage</h2>
      <p className="small muted">Which of the key logs each Entra ID tenant sends to Splunk, gaps most important first.</p>
      <details className="small ms-how">
        <summary>How tenants are counted</summary>
        <p className="muted">
          An input counts for the tenant it, or its account, names; a diagnostic setting for the tenant of the Event Hub inputs that read it.
          The score weighs logs by priority (critical 3, high 2, medium 1; partly collected counts half).
          {" "}<Link to="/build?tab=imports">Name tenants on the Build page</Link> to see names here. A change in what a tenant sends shows on
          the <Link to={searchPath({ type: "azureTenant" })}>tenant</Link> and on <Link to="/changes">Changes</Link> after the next build.
        </p>
      </details>
      <DataTable
        label="Tenant coverage"
        csvName="microsoft-coverage-tenants"
        className="mini-table ms-table"
        rows={rows}
        rowKey={(t) => t.tenant.tenantId}
        initialSort={{ column: 1, dir: "ascending" }}
        columns={[
          { label: "Tenant", value: (t) => t.tenant.label, render: (t) => (
            <span>
              <Link to={entityPath(t.tenant.entities[0].id)}>{t.tenant.label}</Link>
              {t.tenant.label !== t.tenant.tenantId && <div className="muted small"><code>{t.tenant.tenantId}</code></div>}
              {t.tenant.entities.map((e) => <StackTag key={e.id} instance={e.instance} />)}
            </span>
          ) },
          { label: "Score", className: "ms-score-col", value: (t) => t.score, render: (t) => (
            <span>
              <Meter value={t.score} max={100} label={`${t.score}%`} name={`Coverage of ${t.tenant.label}`} />
              <div className="muted small">{t.counts.collected} collected, {t.counts.partly} partly, of {t.rows.length}</div>
            </span>
          ) },
          { label: "Gaps, most important first", value: (t) => t.rows.filter((r) => !isCollecting(r.state)).map((r) => r.log.name).join("; "),
            render: (t) => <LogChips rows={t.rows.filter((r) => !isCollecting(r.state)).sort(gapOrder)} /> },
          { label: "Collected", value: (t) => t.rows.filter((r) => isCollecting(r.state)).map((r) => r.log.name).join("; "),
            render: (t) => <LogChips rows={t.rows.filter((r) => isCollecting(r.state))} />, noSort: true },
          { label: "Logs", value: () => "", noSort: true, render: (t) => (
            <button type="button" className="link-btn nowrap" onClick={() => onPick(t.tenant.tenantId)} aria-label={`Show the logs of ${t.tenant.label}`}>Show its logs</button>
          ) },
        ]}
      />
    </section>
  );
}

/** A hub's status, as bad as its worst issue: a hub read but silent is not "good". */
function hubLabel(r: HubRow): { label: string; tone: "good" | "warning" | "critical" } {
  const s = HUB_STATE[r.state];
  const worst = r.issues.some((i) => i.tone === "critical") ? "critical" : r.issues.length ? "warning" : undefined;
  if (s.tone === "good" && worst) return { label: `${s.label}, with problems`, tone: worst };
  return { label: s.label, tone: worst === "critical" ? "critical" : s.tone };
}

function HubData({ r, builtAt }: { r: HubRow; builtAt: string }) {
  if (r.events === undefined && !r.latest) return <span className="muted small cell-empty">not measured</span>;
  return (
    <span className="small">
      {r.perDay !== undefined ? <>{fmt(r.perDay)} a day</> : <>{(r.events ?? 0).toLocaleString()} events</>}
      {r.latest && <div className="muted">latest {ago(builtAt, r.latest)} before the build</div>}
    </span>
  );
}

/** Every event hub known: who sends to it, which inputs read it, and what is wrong. */
function EventHubTable({ rows, builtAt, imported }: { rows: HubRow[]; builtAt: string; imported: boolean }) {
  const c = hubCounts(rows);
  return (
    <section>
      <h2>Event hubs</h2>
      <p className="small muted">
        {c.hubs} event hub{c.hubs === 1 ? "" : "s"}: {c.read} read, {c.unread} not read, {c.withIssues} with problems.
        {!imported && <> Which logs each one carries is known once the diagnostic settings are <Link to="/build?tab=imports">imported on the Build page</Link>.</>}
      </p>
      <details className="small ms-how">
        <summary>How event hubs are matched</summary>
        <p className="muted">
          The event hubs imported diagnostic settings send to, and those Event Hub inputs of the Splunk Add-on for Microsoft Cloud Services
          read, matched by namespace and event hub name. Events per hub are counted by the source the add-on gives them
          (<code>eventhub://namespace/hub;</code>), when the build has the <em>Events per Azure event hub</em> part.
        </p>
      </details>
      <DataTable
        label="Event hubs"
        csvName="microsoft-coverage-event-hubs"
        className="mini-table ms-table"
        rows={rows}
        rowKey={(r) => r.key}
        initialSort={{ column: 1, dir: "ascending" }}
        columns={[
          { label: "Event hub", className: "ms-name-col", value: (r) => `${r.namespace}/${r.hub}`, render: (r) => (
            <span>
              {r.entities[0] ? <Link to={entityPath(r.entities[0].id)}><strong>{r.hub}</strong></Link> : <strong>{r.hub}</strong>}
              <div className="muted small">namespace {r.namespace}</div>
            </span>
          ) },
          { label: "Status", value: (r) => SEVERITY_ORDER[hubLabel(r).tone] * 10 - r.issues.length, render: (r) => {
            const s = hubLabel(r);
            return <span className={`status-label ${TONE_CLASS[s.tone]}`}>{TONE_ICON[s.tone]} {s.label}</span>;
          } },
          { label: "Sent by", value: (r) => r.settings.length, render: (r) => {
            if (!r.settings.length) return <span className="muted small">{imported ? "No imported setting" : "Not known"}</span>;
            return (
              <span className="small">
                {r.settings.length} setting{r.settings.length === 1 ? "" : "s"}{r.resources.length > 0 && <>: {r.resources.slice(0, 3).join(", ")}{r.resources.length > 3 && `, and ${r.resources.length - 3} more`}</>}
                {r.logs.length > 0 && <div className="chips">{r.logs.map((l) => <span key={l.id} className="chip" title={`${l.group}; priority ${MS_PRIORITY[l.priority].label}; categories ${r.categories.join(", ")}`}>{l.name}</span>)}</div>}
                {!r.logs.length && r.categories.length > 0 && <div className="muted">{r.categories.join(", ")}</div>}
              </span>
            );
          } },
          { label: "Read by", value: (r) => r.readers.map((i) => i.name).join("; "), noSort: true, render: (r) => r.readers.length ? (
            <ul className="plain-list small">
              {r.readers.map((i) => (
                <li key={i.id}>
                  <Link to={entityPath(i.id)}>{i.name}</Link>
                  {r.state === "otherNamespace" ? <span className="muted"> (namespace {i.namespace})</span> : <span className="muted"> group {i.consumerGroup || "$Default"}</span>}
                  {i.disabled && <span className="muted"> (disabled)</span>}
                  <StackTag instance={i.instance} />
                </li>
              ))}
            </ul>
          ) : <span className="muted small">No input</span> },
          { label: "Lands in", value: (r) => [...r.indexes, ...r.sourcetypes].join(" "), render: (r) => r.indexes.length
            ? <span className="small"><span className="chips">{r.sourcetypes.map((x) => <code key={x} className="chip">{x}</code>)}</span><div className="muted">index {r.indexes.join(", ")}</div></span>
            : <span className="muted cell-empty">—</span> },
          { label: "Data", className: "ms-data-col", value: (r) => r.perDay ?? r.events ?? -1, render: (r) => <HubData r={r} builtAt={builtAt} /> },
          { label: "What to do", className: "ms-todo-col", value: (r) => [...r.issues.map((i) => i.message), HUB_STATE[r.state].fix].join(" "), noSort: true,
            render: (r) => <IssueList issues={r.issues.map((i) => ({ label: HUB_ISSUE[i.issue], tone: i.tone, message: i.message }))} fix={HUB_STATE[r.state].fix || undefined} /> },
        ]}
      />
    </section>
  );
}

/** One group of key logs; a fix every row shares is said once, above the table. */
function LogGroup({ group, rows, builtAt }: { group: MsGroup; rows: MsLogRow[]; builtAt: string }) {
  const fixes = new Set(rows.map((r) => r.fix));
  const shared = rows.length > 1 && fixes.size === 1 ? [...fixes][0] : "";
  return (
    <section>
      <h3>{GROUP_TITLE[group]}</h3>
      {shared && <p className="small ms-shared-fix"><strong>For each of these:</strong> {shared}</p>}
      <DataTable
        label={`${GROUP_TITLE[group]} logs`}
        csvName={`microsoft-coverage-${group.toLowerCase().replace(/\W+/g, "-")}`}
        className="mini-table ms-table"
        rows={rows}
        rowKey={(r) => r.log.id}
        initialSort={{ column: 1, dir: "ascending" }}
        columns={[
          { label: "Log", className: "ms-name-col", value: (r) => r.log.name, render: (r) => <><strong>{r.log.name}</strong> <PriorityChip p={r.log.priority} /><div className="muted small">{r.log.why}</div></> },
          { label: "Status", value: (r) => STATE_ORDER[r.state] * 10 - MS_PRIORITY[r.log.priority].weight, render: (r) => <><StateLabel state={r.state} /><Parts parts={r.parts} /></> },
          { label: "Collected through", value: (r) => [...r.inputs.map((i) => i.name), ...r.categories.map((c) => c.name)].join("; "), render: (r) => <Via r={r} />, noSort: true },
          { label: "Lands in", value: (r) => [...r.sourcetypes, ...r.indexes].join(" "), render: (r) => <Landing r={r} /> },
          { label: "Data", className: "ms-data-col", value: (r) => r.perDay ?? r.events ?? -1, render: (r) => <DataSeen r={r} builtAt={builtAt} /> },
          { label: "Used by", className: "ms-used-col", title: "Searches and detections that read it, or detections that need it", value: (r) => (isCollecting(r.state) ? r.searches.length : -r.needing.length), render: (r) => <Searches r={r} /> },
          { label: "What to do", className: "ms-todo-col", noSort: true, value: (r) => [...r.issues.map((i) => i.message), r.fix].join(" "),
            render: (r) => <IssueList issues={r.issues.map((i) => ({ label: MS_ISSUE[i.issue], tone: i.tone, message: i.message }))} fix={shared ? undefined : r.fix || undefined} /> },
        ]}
      />
    </section>
  );
}

/** Microsoft cloud log coverage (preview): which key Entra ID, Microsoft 365, Defender and
 * Azure logs Splunk collects, whether they work, and what the gaps cost. */
export function MicrosoftCoveragePage() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const panel = useRef<HTMLDivElement>(null);
  const printing = usePrinting();
  const stacks = useMemo(() => {
    const withMs = new Set(catalog.ofType("input").filter((e) => (e.properties as { microsoft?: unknown } | undefined)?.microsoft).map((e) => e.instance));
    return catalog.bundle.instances.filter((i) => withMs.has(i.id));
  }, [catalog]);
  const stack = stacks.some((s) => s.id === params.get("stack")) ? params.get("stack")! : "";
  const state = oneOf(params.get("state"), STATES, "all");
  const tenants = useMemo(() => msTenants(catalog, stack), [catalog, stack]);
  const tenant = tenants.find((t) => t.tenantId === params.get("tenant")?.toLowerCase());
  const cov = useMemo(() => microsoftCoverage(catalog, stack, tenant?.tenantId ?? ""), [catalog, stack, tenant]);
  const byTenant = useMemo(() => tenantCoverage(catalog, stack), [catalog, stack]);
  const subsAll = useMemo(() => msSubscriptions(catalog, stack), [catalog, stack]);
  const subs = tenant ? subsAll.filter((s) => s.tenantIds.includes(tenant.tenantId)) : subsAll;
  const addOns = useMemo(() => msAddOns(catalog, stack), [catalog, stack]);
  const retired = useMemo(() => msRetired(catalog, stack), [catalog, stack]);
  const hubs = useMemo(() => eventHubCoverage(catalog, stack, tenant?.tenantId ?? ""), [catalog, stack, tenant]);
  const builtAt = catalog.bundle.generatedAt ?? new Date().toISOString();

  // Tabs shown only when they have something; the logs always.
  const views: [View, string, number | undefined][] = [
    ["logs", "Key logs", undefined],
    ...(!tenant && byTenant.length > 1 ? [["tenants", "Tenants", byTenant.length] as [View, string, number]] : []),
    ...(hubs.length ? [["hubs", "Event hubs", hubs.length] as [View, string, number]] : []),
    ...(subs.length ? [["subscriptions", "Azure subscriptions", subs.length] as [View, string, number]] : []),
    ...(addOns.length || retired.length ? [["addons", "Add-ons", addOns.length] as [View, string, number]] : []),
  ];
  const asked = oneOf(params.get("view"), VIEWS, "logs");
  const view: View = views.some(([v]) => v === asked) ? asked : "logs";

  const heading = (
    <div className="title-row">
      <div className="ms-title">
        <h1>Microsoft cloud log coverage</h1>
        <span className="badge" title="A first version: what it counts may change">Preview</span>
      </div>
      {stacks.length > 0 && (
        <div className="ms-actions print-hide">
          <button type="button" className="btn btn-small" onClick={() => downloadText(`microsoft-cloud-log-coverage${stack ? `-${stack}` : ""}.csv`, toCsv(msReport(catalog, stack)))}
            title="Every tenant and log, with status, data, retention, detections and what to do">Download audit report (CSV)</button>
          <button type="button" className="btn btn-small" onClick={() => window.print()}>Print</button>
        </div>
      )}
    </div>
  );

  if (!stacks.length) {
    return (
      <div className="stack">
        {heading}
        <p className="notice">
          No input of a Microsoft add-on (Cloud Services, Office 365, Microsoft Azure, Microsoft Security) is on the stacks shown, so there is
          nothing to measure here: every key log would read as not collected. If another stack collects them, choose it, or all stacks, in the
          stack picker at the top.
        </p>
      </div>
    );
  }

  const counts = msCounts(cov.rows);
  const score = msScore(cov.rows);
  const withIssues = cov.rows.filter((r) => r.issues.length);
  const blocked = cov.rows.filter((r) => !isCollecting(r.state)).reduce((n, r) => n + r.needing.length, 0);
  const rows = cov.rows.filter((r) => matches(r, state));
  const pick = (s: StateFilter) => {
    update({ state: s === state || s === "all" ? null : s, view: null });
    // The tables are below the tiles: bring them into view, as Health and Servers do.
    requestAnimationFrame(() => jumpTo(panel.current));
  };
  const tile = (s: Exclude<StateFilter, "all">) => ({ onClick: () => pick(s), active: state === s, title: state === s ? "Show all logs" : "Show only these (again to show all)" });
  const notReaching = counts.notRead + counts.disabled;
  const tab = (v: View) => update({ view: v === "logs" ? null : v });

  const section = (v: View): ReactNode => {
    let content: ReactNode;
    if (v === "tenants") content = <TenantTable rows={byTenant} onPick={(t) => update({ tenant: t, state: null, view: null })} />;
    else if (v === "hubs") content = <EventHubTable rows={hubs} builtAt={builtAt} imported={cov.settingsImported} />;
    else if (v === "subscriptions") {
      content = (
        <section>
          <h2>Azure subscriptions</h2>
          <p className="small muted">The subscriptions Microsoft inputs name, and whether an enabled Azure activity log input reads each one.</p>
          <details className="small ms-how">
            <summary>What is not counted</summary>
            <p className="muted">Subscriptions no input names are not known here; activity logs sent by diagnostic settings cannot be matched to a subscription (their ids are not kept).</p>
          </details>
          <DataTable
            label="Azure subscriptions"
            csvName="microsoft-coverage-subscriptions"
            className="mini-table ms-table"
            rows={subs}
            rowKey={(s) => s.entity.id}
            columns={[
              { label: "Subscription", value: (s) => s.entity.name, render: (s) => <span><Link to={entityPath(s.entity.id)}>{name(s.entity)}</Link> <StackTag instance={s.entity.instance} /></span> },
              { label: "Tenant", value: (s) => s.tenants.join(", ") || "—" },
              { label: "Activity log", value: (s) => s.activityLog, render: (s) => <StateLabel state={s.activityLog === "collected" ? "collected" : s.activityLog === "disabled" ? "disabled" : "missing"} /> },
              { label: "Read by", value: (s) => s.services.join(", "), render: (s) => s.services.length ? <span className="small">{s.services.join(", ")}</span> : <span className="muted cell-empty">—</span> },
            ]}
          />
        </section>
      );
    } else if (v === "addons") {
      content = (
        <section>
          <h2>Microsoft add-ons</h2>
          <p className="small muted">
            The Microsoft add-ons installed or used and their versions on each stack (all tenants), and add-ons or Microsoft APIs that were retired.
            Newer versions come from the Splunkbase Version Catalog app, when it is installed.
          </p>
          {addOns.length > 0 && (
            <DataTable
              label="Microsoft add-ons"
              csvName="microsoft-add-ons"
              className="mini-table ms-table"
              rows={addOns}
              rowKey={(a) => a.folder}
              columns={[
                { label: "Add-on", value: (a) => a.name, render: (a) => <span><strong>{a.name}</strong><div className="muted small"><code>{a.folder}</code></div></span> },
                { label: "Version", value: (a) => a.versions.map((v) => v.version ?? "").join(" "), render: (a) => (
                  <ul className="plain-list small">{a.versions.map((v) => (
                    <li key={v.stack}>{v.app ? <Link to={entityPath(v.app.id)}>{v.version ?? "unknown"}</Link> : <span className="muted">not catalogued</span>} <StackTag instance={v.stack} /></li>
                  ))}</ul>
                ) },
                { label: "Enabled inputs", value: (a) => a.inputs },
                { label: "To do", className: "ms-todo-col", value: (a) => a.problems.join(" "), render: (a) => a.problems.length
                  ? <div className="small">{a.problems.map((p) => <p key={p} className="ms-issue-text"><span className="status-label status-warning">! To do</span> {p}</p>)}</div>
                  : <span className="muted cell-empty">—</span> },
              ]}
            />
          )}
          {retired.length > 0 && (
            <>
              <h3>Inputs on retired APIs or add-ons</h3>
              <ul className="plain-list">
                {retired.map((r) => (
                  <li key={r.input.id + r.message}><span className="status-label status-warning">! Retired</span> <Link to={entityPath(r.input.id)}>{r.input.name}</Link> <StackTag instance={r.input.instance} /> <span className="small">{r.message}</span></li>
                ))}
              </ul>
            </>
          )}
        </section>
      );
    } else {
      content = (
        <>
          <h2 className="visually-hidden">Key logs</h2>
          {cov.hubInputs > 0 && !cov.settingsImported && (
            <p className="notice">
              {cov.hubInputs} Event Hub input{cov.hubInputs === 1 ? " reads" : "s read"} Azure logs, but which logs flow through them is not known:
              {" "}<Link to="/build?tab=imports">import the Azure diagnostic settings on the Build page</Link> to count Entra ID, Defender and resource logs sent to event hubs.
            </p>
          )}
          {state !== "all" && (
            <p className="small ms-filter-note" role="status">
              Showing logs {FILTER_TEXT[state]}: {rows.length} of {cov.rows.length}. <button type="button" className="link-btn" onClick={() => pick("all")}>Show all</button>
            </p>
          )}
          {MS_GROUPS.map((g) => {
            const these = rows.filter((r) => r.log.group === g);
            return these.length ? <LogGroup key={g} group={g} rows={these} builtAt={builtAt} /> : null;
          })}
          {!rows.length && <p className="muted">No log matches.</p>}
        </>
      );
    }
    return content;
  };

  return (
    <div className="stack ms-page">
      <div>
        {heading}
        <p className="lede">
          Which key Microsoft cloud logs reach Splunk, whether they work, and which detections need the ones that do not. From the catalog only;
          nothing is asked of Azure or Microsoft 365.
        </p>
        <details className="small ms-how">
          <summary>How this is worked out</summary>
          <p className="muted">
            A log counts as collected through an input of a Microsoft add-on, or through an Azure diagnostic category streamed to an event hub that an
            Event Hub input reads (the settings are imported on the Build page). For each log: how it is collected, whether events arrive and how late,
            how long they are kept, and which searches use it or detections need it. With all stacks, what every stack collects counts together.
          </p>
        </details>
      </div>

      {(stacks.length > 1 || tenants.length > 0) && (
        <div className="filters sched-pick print-hide">
          {stacks.length > 1 && (
            <label>Stack{" "}
              <select value={stack} onChange={(e) => update({ stack: e.target.value || null })}>
                <option value="">All stacks</option>
                {stacks.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </select>
            </label>
          )}
          {tenants.length > 0 && (
            <label>Tenant{" "}
              <select value={tenant?.tenantId ?? ""} onChange={(e) => update({ tenant: e.target.value || null })}>
                <option value="">All tenants</option>
                {tenants.map((t) => <option key={t.tenantId} value={t.tenantId}>{t.label}</option>)}
              </select>
            </label>
          )}
        </div>
      )}
      {tenant && (
        <p className="small">
          Showing the logs collected from the tenant <strong>{tenant.label}</strong>.
          {cov.unknownTenant > 0 && <> {cov.unknownTenant} Microsoft input{cov.unknownTenant === 1 ? " names" : "s name"} no tenant and {cov.unknownTenant === 1 ? "is" : "are"} left out.</>}
          {cov.unknownTenantCategories > 0 && <> {cov.unknownTenantCategories} diagnostic categor{cov.unknownTenantCategories === 1 ? "y goes" : "ies go"} to event hubs no input reads, so {cov.unknownTenantCategories === 1 ? "its" : "their"} tenant is not known: see them with all tenants.</>}
          {" "}<button type="button" className="link-btn" onClick={() => update({ tenant: null })}>Show all tenants</button>
        </p>
      )}

      <StatTiles label="Microsoft cloud logs">
        <StatTile value={score} unit="%" label="coverage score" note="weighted by priority" severity={score < 50 ? "critical" : score < 80 ? "warning" : undefined} />
        <StatTile value={counts.collected} of={cov.rows.length} label="collected" {...tile("collected")} />
        <StatTile value={counts.partly} label="partly collected" severity={counts.partly ? "warning" : undefined} {...tile("partly")} />
        <StatTile value={notReaching} label="not reaching Splunk, or input disabled" severity={notReaching ? "warning" : undefined} {...tile("notReaching")} />
        <StatTile value={counts.missing} label="not collected" severity={counts.missing ? "critical" : undefined} {...tile("missing")} />
        <StatTile value={withIssues.length} label="collected logs with problems" note="silent, errors, late, twice, retention, CIM" severity={withIssues.length ? "warning" : undefined} {...tile("issues")} />
        <StatTile value={blocked} label="detections need a log not collected" severity={blocked ? "critical" : undefined} note={blocked ? "on Coverage" : undefined} to={blocked ? "/coverage" : undefined} />
      </StatTiles>

      {views.length > 1 && (
        <div className="tabs topo-tabs print-hide" role="tablist" aria-label="Sections" onKeyDown={onTabKeys}>
          {views.map(([id, label, n]) => (
            <button key={id} id={`ms-tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls="ms-panel" tabIndex={view === id ? 0 : -1}
              className={view === id ? "tab active" : "tab"} onClick={() => tab(id)}>
              {label}{n !== undefined && <span className="muted"> {n}</span>}
            </button>
          ))}
        </div>
      )}
      <div id="ms-panel" ref={panel} role={views.length > 1 ? "tabpanel" : undefined} aria-labelledby={views.length > 1 ? `ms-tab-${view}` : undefined} className="ms-panel">
        {/* A printed report has every section, not only the open tab. */}
        {printing ? views.map(([v]) => <Fragment key={v}>{section(v)}</Fragment>) : section(view)}
      </div>
    </div>
  );
}
