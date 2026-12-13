import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useCatalog } from "../lib/CatalogContext";
import { DataTable } from "../components/DataTable";
import { StackTag } from "../components/StackTag";
import { StatTile, StatTiles } from "../components/StatTile";
import { Meter } from "../components/Meter";
import { entityPath, searchPath } from "../lib/routes";
import { useUrlState } from "../lib/urlState";
import { oneOf } from "../lib/params";
import { downloadText, toCsv } from "../lib/health";
import {
  MS_GROUPS, MS_ISSUE, MS_PRIORITY, MS_STATE, gapOrder, isCollecting, microsoftCoverage, msAddOns, msCounts, msReport,
  msRetired, msScore, msSubscriptions, msTenants, tenantCoverage,
  type MsLogRow, type MsPart, type MsPriority, type MsState, type MsTenantRow,
} from "../lib/microsoftCoverage";
import { HUB_ISSUE, HUB_STATE, eventHubCoverage, hubCounts, type HubRow } from "../lib/eventHubCoverage";

const STATES = ["all", "collected", "partly", "notRead", "disabled", "missing", "issues"] as const;
const TONE_CLASS = { good: "status-good", warning: "status-warning", critical: "status-critical" } as const;
const PART_ICON: Record<MsPart["state"], string> = { read: "✓", notRead: "!", absent: "✕" };
const PART_WORD: Record<MsPart["state"], string> = { read: "sent and read", notRead: "sent, not read", absent: "not sent" };

function StateLabel({ state }: { state: MsState }) {
  const s = MS_STATE[state];
  return <span className={`status-label ${TONE_CLASS[s.tone]}`}>{s.icon} {s.label}</span>;
}

function PriorityChip({ p }: { p: MsPriority }) {
  return <span className={`chip ms-priority ms-priority-${p}`} title={`Priority: ${MS_PRIORITY[p].label}`}>{MS_PRIORITY[p].label}</span>;
}

const name = (e: { displayName?: string | null; name: string }) => e.displayName ?? e.name;
const fmt = (n: number) => (n >= 100 ? Math.round(n).toLocaleString() : n.toFixed(n < 10 ? 1 : 0));

function Via({ r }: { r: MsLogRow }) {
  if (!r.inputs.length && !r.categories.length) return <span className="muted">—</span>;
  return (
    <ul className="plain-list">
      {r.inputs.map((i) => (
        <li key={i.id}>
          <Link to={entityPath(i.id)}>{i.name.replace(/^[^:]+:\/\//, "")}</Link>
          {i.disabled && <span className="muted"> (disabled)</span>}
          <StackTag instance={i.instance} />
        </li>
      ))}
      {r.categories.map((c) => (
        <li key={c.entity.id}>
          <Link to={entityPath(c.entity.id)}>{c.name}</Link>
          <span className="muted small"> diagnostic category, {String((c.entity.properties as { resource?: string } | undefined)?.resource ?? "")}: {c.status}</span>
        </li>
      ))}
    </ul>
  );
}

function Parts({ parts }: { parts: MsPart[] }) {
  if (!parts.length) return null;
  const read = parts.filter((p) => p.state === "read").length;
  const kind = parts[0].kind === "category" ? "categories" : "content types";
  return (
    <div className="small">
      <span className="muted">{read} of {parts.length} {kind}:</span>{" "}
      <span className="chips">{parts.map((p) => <span key={p.name} className="chip" title={`${p.name}: ${PART_WORD[p.state]}`}>{PART_ICON[p.state]} {p.name}</span>)}</span>
    </div>
  );
}

function Landing({ r }: { r: MsLogRow }) {
  if (!r.sourcetypes.length && !r.indexes.length) return <span className="muted">—</span>;
  return (
    <span>
      {r.sourcetypes.map((s) => <code key={s} className="chip">{s}</code>)}
      {r.indexes.length > 0 && <div className="small muted">index {r.indexes.join(", ")}{r.retentionDays !== undefined && <>, kept {Math.round(r.retentionDays)} days</>}</div>}
      {r.dataModels.length > 0 && <div className="small muted">CIM: {r.dataModels.join(", ")}</div>}
    </span>
  );
}

function DataSeen({ r, builtAt }: { r: MsLogRow; builtAt: string }) {
  if (r.events === undefined && !r.latest) return <span className="muted">Not measured</span>;
  const ago = r.latest ? Math.max(0, Math.floor((Date.parse(builtAt) - Date.parse(r.latest)) / 3600_000)) : undefined;
  return (
    <span className="small">
      {r.perDay !== undefined ? <>{fmt(r.perDay)} events a day</> : <>{(r.events ?? 0).toLocaleString()} events</>}
      {r.mbPerDay !== undefined && <div className="muted">{fmt(r.mbPerDay)} MB a day</div>}
      {ago !== undefined && <div className="muted">latest {ago < 48 ? `${ago} h` : `${Math.floor(ago / 24)} days`} before the build</div>}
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
  if (!r.sourcetypes.length) return <span className="muted">—</span>;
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

function Todo({ r }: { r: MsLogRow }) {
  if (!r.fix && !r.issues.length) return <span className="muted">—</span>;
  return (
    <div className="small">
      {r.issues.map((i) => <p key={i.issue + i.message} className="ms-issue"><span className="status-label status-warning">! {MS_ISSUE[i.issue]}</span> {i.message}</p>)}
      {r.fix && <p className="ms-issue">{r.fix}</p>}
    </div>
  );
}

function LogChips({ rows }: { rows: MsLogRow[] }) {
  if (!rows.length) return <span className="muted">—</span>;
  return (
    <span className="chips">
      {rows.map((r) => <span key={r.log.id} className="chip" title={`${r.log.group}: ${MS_STATE[r.state].label}; priority ${MS_PRIORITY[r.log.priority].label}`}>{MS_STATE[r.state].icon} {r.log.name}</span>)}
    </span>
  );
}

/** Each tenant's coverage of the key logs: one row a tenant, its gaps named, worst first. */
function TenantTable({ rows, onPick }: { rows: MsTenantRow[]; onPick: (tenantId: string) => void }) {
  return (
    <section>
      <h2>Tenant coverage</h2>
      <p className="small muted">
        The Entra ID tenants the Microsoft add-ons collect from, and which of the key logs each one sends to Splunk. An input
        counts for the tenant it, or its account, names; a diagnostic setting for the tenant of the Event Hub inputs that read it.
        {" "}The score weighs logs by priority (critical 3, high 2, medium 1; partly collected counts half).
        {" "}Name tenants on the Build page (tenant id, tenant name) to see names here. A change in what a tenant sends shows on the <Link to={searchPath({ type: "azureTenant" })}>tenant</Link> and on <Link to="/changes">Changes</Link> after the next build.
      </p>
      <DataTable
        label="Tenant coverage"
        csvName="microsoft-coverage-tenants"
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
          { label: "Score", value: (t) => t.score, render: (t) => (
            <Meter value={t.score} max={100} label={`${t.score}% · ${t.counts.collected + t.counts.partly} / ${t.rows.length} logs`} name={`Coverage of ${t.tenant.label}`} />
          ) },
          { label: "Collected logs", value: (t) => t.rows.filter((r) => isCollecting(r.state)).map((r) => r.log.name).join("; "),
            render: (t) => <LogChips rows={t.rows.filter((r) => isCollecting(r.state))} />, noSort: true },
          { label: "Gaps, most important first", value: (t) => t.rows.filter((r) => !isCollecting(r.state)).length,
            render: (t) => <LogChips rows={t.rows.filter((r) => !isCollecting(r.state)).sort(gapOrder)} /> },
          { label: "Logs", value: () => "", noSort: true, render: (t) => (
            <button type="button" className="btn btn-small" onClick={() => onPick(t.tenant.tenantId)} aria-label={`Show the logs of ${t.tenant.label}`}>Show its logs</button>
          ) },
        ]}
      />
    </section>
  );
}

function HubData({ r, builtAt }: { r: HubRow; builtAt: string }) {
  if (r.events === undefined && !r.latest) return <span className="muted small">Not measured</span>;
  const ago = r.latest ? Math.max(0, Math.floor((Date.parse(builtAt) - Date.parse(r.latest)) / 3600_000)) : undefined;
  return (
    <span className="small">
      {r.perDay !== undefined ? <>{fmt(r.perDay)} events a day</> : <>{(r.events ?? 0).toLocaleString()} events</>}
      {ago !== undefined && <div className="muted">latest {ago < 48 ? `${ago} h` : `${Math.floor(ago / 24)} days`} before the build</div>}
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
        The Azure event hubs that imported diagnostic settings send to, or that Event Hub inputs of the Splunk Add-on for Microsoft
        Cloud Services read (matched by namespace and event hub name), with their consumer groups.{" "}
        {c.hubs} event hub{c.hubs === 1 ? "" : "s"}: {c.read} read, {c.unread} not read, {c.withIssues} with problems.
        {!imported && <> Which logs each one carries is known once the diagnostic settings are <Link to="/build">imported on the Build page</Link>.</>}
      </p>
      <DataTable
        label="Event hubs"
        csvName="microsoft-coverage-event-hubs"
        rows={rows}
        rowKey={(r) => r.key}
        columns={[
          { label: "Event hub", className: "ms-log-col", value: (r) => `${r.namespace}/${r.hub}`, render: (r) => {
            const s = HUB_STATE[r.state];
            return (
              <span>
                {r.entities[0] ? <Link to={entityPath(r.entities[0].id)}><strong>{r.hub}</strong></Link> : <strong>{r.hub}</strong>}
                <div className="muted small">namespace {r.namespace}</div>
                <span className={`status-label ${TONE_CLASS[s.tone]}`}>{s.icon} {s.label}</span>
              </span>
            );
          } },
          { label: "Sent by", value: (r) => r.settings.length, render: (r) => {
            if (!r.settings.length) return <span className="muted small">{imported ? "No imported setting" : "Not known"}</span>;
            return (
              <span className="small">
                {r.settings.length} diagnostic setting{r.settings.length === 1 ? "" : "s"}{r.resources.length > 0 && <>: {r.resources.slice(0, 3).join(", ")}{r.resources.length > 3 && `, and ${r.resources.length - 3} more`}</>}
                {r.categories.length > 0 && <div className="chips">{r.categories.slice(0, 8).map((x) => <span key={x} className="chip">{x}</span>)}{r.categories.length > 8 && <span className="muted"> +{r.categories.length - 8}</span>}</div>}
              </span>
            );
          } },
          { label: "Key logs", value: (r) => r.logs.map((l) => l.name).join("; "), render: (r) => r.logs.length
            ? <span className="chips">{r.logs.map((l) => <span key={l.id} className="chip" title={`${l.group}; priority ${MS_PRIORITY[l.priority].label}`}>{l.name}</span>)}</span>
            : <span className="muted">—</span>, noSort: true },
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
          ) : <span className="muted">No input</span> },
          { label: "Lands in", value: (r) => [...r.indexes, ...r.sourcetypes].join(" "), render: (r) => r.indexes.length
            ? <span className="small">index {r.indexes.join(", ")}<div>{r.sourcetypes.map((x) => <code key={x} className="chip">{x}</code>)}</div></span>
            : <span className="muted">—</span> },
          { label: "Data", value: (r) => r.perDay ?? r.events ?? -1, render: (r) => <HubData r={r} builtAt={builtAt} /> },
          { label: "What to do", value: (r) => [...r.issues.map((i) => i.message), HUB_STATE[r.state].fix].join(" "), render: (r) => (
            !r.issues.length && !HUB_STATE[r.state].fix ? <span className="muted">—</span> : (
              <div className="small">
                {r.issues.map((i) => <p key={i.issue + i.message} className="ms-issue"><span className={`status-label ${TONE_CLASS[i.tone]}`}>{i.tone === "critical" ? "✕" : "!"} {HUB_ISSUE[i.issue]}</span> {i.message}</p>)}
                {HUB_STATE[r.state].fix && <p className="ms-issue">{HUB_STATE[r.state].fix}</p>}
              </div>
            )
          ) },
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
  const subs = useMemo(() => msSubscriptions(catalog, stack), [catalog, stack]);
  const addOns = useMemo(() => msAddOns(catalog, stack), [catalog, stack]);
  const retired = useMemo(() => msRetired(catalog, stack), [catalog, stack]);
  const hubs = useMemo(() => eventHubCoverage(catalog, stack, tenant?.tenantId ?? ""), [catalog, stack, tenant]);
  const counts = msCounts(cov.rows);
  const score = msScore(cov.rows);
  const withIssues = cov.rows.filter((r) => r.issues.length);
  const blocked = cov.rows.filter((r) => !isCollecting(r.state)).reduce((n, r) => n + r.needing.length, 0);
  const rows = cov.rows.filter((r) => state === "all" || (state === "issues" ? r.issues.length > 0 : r.state === state));
  const pick = (s: (typeof STATES)[number]) => update({ state: s === state || s === "all" ? null : s });
  const builtAt = catalog.bundle.generatedAt ?? new Date().toISOString();
  const report = () => downloadText(`microsoft-cloud-log-coverage${stack ? `-${stack}` : ""}.csv`, toCsv(msReport(catalog, stack)));

  return (
    <div className="stack">
      <div>
        <h1>Microsoft cloud log coverage <span className="badge" title="A first version: tell us what it gets wrong">Preview</span></h1>
        <p className="lede">
          Which key Microsoft cloud logs Splunk collects: through the inputs of the Microsoft add-ons, or through Azure
          diagnostic settings streamed to an event hub an Event Hub input reads. For each log: how it is collected, whether
          events arrive, how long they are kept, and which searches use it or detections need it. From the catalog only;
          nothing is asked of Azure or Microsoft 365.
        </p>
      </div>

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
        <button type="button" className="btn btn-small" onClick={report} title="Every tenant and log, with status, data, retention, detections and what to do">Download audit report (CSV)</button>
        <button type="button" className="btn btn-small" onClick={() => window.print()}>Print</button>
      </div>
      {tenant && (
        <p className="small">
          Showing the logs collected from the tenant <strong>{tenant.label}</strong>.
          {cov.unknownTenant > 0 && <> {cov.unknownTenant} Microsoft input{cov.unknownTenant === 1 ? " names" : "s name"} no tenant and {cov.unknownTenant === 1 ? "is" : "are"} left out.</>}
          {cov.unknownTenantCategories > 0 && <> {cov.unknownTenantCategories} diagnostic categor{cov.unknownTenantCategories === 1 ? "y goes" : "ies go"} to event hubs no input reads, so {cov.unknownTenantCategories === 1 ? "its" : "their"} tenant is not known: see them with all tenants.</>}
          {" "}<button type="button" className="link-btn" onClick={() => update({ tenant: null })}>Show all tenants</button>
        </p>
      )}

      <StatTiles label="Microsoft cloud logs">
        <StatTile value={score} unit="%" label="coverage score" note="weighted by priority" />
        <StatTile value={counts.collected} of={cov.rows.length} label="collected" onClick={() => pick("collected")} active={state === "collected"} />
        <StatTile value={counts.partly} label="partly collected" severity={counts.partly ? "warning" : undefined} onClick={() => pick("partly")} active={state === "partly"} />
        <StatTile value={counts.notRead + counts.disabled} label="not reaching Splunk, or input disabled" severity={counts.notRead + counts.disabled ? "warning" : undefined}
          onClick={() => pick(counts.notRead ? "notRead" : "disabled")} active={state === "notRead" || state === "disabled"} />
        <StatTile value={counts.missing} label="not collected" severity={counts.missing ? "critical" : undefined} onClick={() => pick("missing")} active={state === "missing"} />
        <StatTile value={withIssues.length} label="collected logs with problems" note="silent, errors, late, twice, retention, CIM" severity={withIssues.length ? "warning" : undefined} onClick={() => pick("issues")} active={state === "issues"} />
        <StatTile value={blocked} label="detections need a log not collected" severity={blocked ? "critical" : undefined} to="/coverage" />
      </StatTiles>

      {cov.hubInputs > 0 && !cov.settingsImported && (
        <p className="notice">
          {cov.hubInputs} Event Hub input{cov.hubInputs === 1 ? " reads" : "s read"} Azure logs, but which logs flow through them is not known:
          {" "}<Link to="/build">import the Azure diagnostic settings on the Build page</Link> to count Entra ID, Defender and resource logs sent to event hubs.
        </p>
      )}

      {!tenant && byTenant.length > 0 && (
        <TenantTable rows={byTenant} onPick={(t) => update({ tenant: t, state: null })} />
      )}

      {state !== "all" && (
        <p className="small">Showing logs that are {state === "issues" ? "collected with problems" : MS_STATE[state].label.toLowerCase()}. <button type="button" className="link-btn" onClick={() => pick("all")}>Show all</button></p>
      )}

      {MS_GROUPS.map((g) => {
        const these = rows.filter((r) => r.log.group === g);
        if (!these.length) return null;
        return (
          <section key={g}>
            <h2>{g}</h2>
            <DataTable
              label={`${g} logs`}
              csvName={`microsoft-coverage-${g.toLowerCase().replace(/\W+/g, "-")}`}
              rows={these}
              rowKey={(r) => r.log.id}
              columns={[
                { label: "Log", className: "ms-log-col", value: (r) => r.log.name, render: (r) => <><strong>{r.log.name}</strong> <PriorityChip p={r.log.priority} /><div className="muted small">{r.log.why}</div></> },
                { label: "Status", value: (r) => MS_STATE[r.state].label, render: (r) => <><StateLabel state={r.state} /><Parts parts={r.parts} /></> },
                { label: "Collected through", value: (r) => [...r.inputs.map((i) => i.name), ...r.categories.map((c) => c.name)].join("; "), render: (r) => <Via r={r} />, noSort: true },
                { label: "Lands in", value: (r) => [...r.sourcetypes, ...r.indexes].join(" "), render: (r) => <Landing r={r} /> },
                { label: "Data", value: (r) => r.perDay ?? r.events ?? -1, render: (r) => <DataSeen r={r} builtAt={builtAt} /> },
                { label: "Searches and detections", value: (r) => (isCollecting(r.state) ? r.searches.length : -r.needing.length), render: (r) => <Searches r={r} /> },
                { label: "What to do", value: (r) => [...r.issues.map((i) => i.message), r.fix].join(" "), render: (r) => <Todo r={r} /> },
              ]}
            />
          </section>
        );
      })}
      {!rows.length && <p className="muted">No log matches.</p>}

      {hubs.length > 0 && <EventHubTable rows={hubs} builtAt={builtAt} imported={cov.settingsImported} />}

      {subs.length > 0 && (
        <section>
          <h2>Azure subscriptions</h2>
          <p className="small muted">The Azure subscriptions Microsoft inputs name, and whether an enabled Azure activity log input reads each one. Subscriptions no input names are not known here; activity logs sent by diagnostic settings cannot be matched to a subscription (their ids are not kept).</p>
          <DataTable
            label="Azure subscriptions"
            csvName="microsoft-coverage-subscriptions"
            rows={subs}
            rowKey={(s) => s.entity.id}
            columns={[
              { label: "Subscription", value: (s) => s.entity.name, render: (s) => <span><Link to={entityPath(s.entity.id)}>{name(s.entity)}</Link> <StackTag instance={s.entity.instance} /></span> },
              { label: "Tenant", value: (s) => s.tenants.join(", ") || "—" },
              { label: "Activity log", value: (s) => s.activityLog, render: (s) => <StateLabel state={s.activityLog === "collected" ? "collected" : s.activityLog === "disabled" ? "disabled" : "missing"} /> },
              { label: "Read by", value: (s) => s.services.join(", "), render: (s) => s.services.length ? <span className="small">{s.services.join(", ")}</span> : <span className="muted">—</span> },
            ]}
          />
        </section>
      )}

      {(addOns.length > 0 || retired.length > 0) && (
        <section>
          <h2>Microsoft add-ons</h2>
          <p className="small muted">The Microsoft add-ons installed or used, their versions on each stack, and add-ons or Microsoft APIs that were retired (as known at this release). Newer versions come from the Splunkbase Version Catalog app, when it is installed.</p>
          {addOns.length > 0 && (
            <DataTable
              label="Microsoft add-ons"
              csvName="microsoft-add-ons"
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
                { label: "To do", value: (a) => a.problems.join(" "), render: (a) => a.problems.length
                  ? <div className="small">{a.problems.map((p) => <p key={p} className="ms-issue"><span className="status-label status-warning">!</span> {p}</p>)}</div>
                  : <span className="muted">—</span> },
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
      )}
    </div>
  );
}
