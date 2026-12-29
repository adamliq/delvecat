import { Fragment, useEffect, useMemo, useRef, type ReactNode } from "react";
import { byLabel } from "../lib/alpha";
import { Link } from "react-router-dom";
import { useCatalog, useCatalogState } from "../lib/CatalogContext";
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
import { scrollBehavior } from "../lib/motion";
import { IN_SPLUNK } from "../lib/splunkSource";
import { useHistoryParams } from "../lib/urlState";
import {
  MS_GROUPS, MS_ISSUE, MS_PRIORITY, MS_STATE, gapOrder, isCollecting, microsoftCoverage, msAddOns, msCounts, msReport,
  msRetired, msScore, msSubscriptions, msTenants, tenantCoverage,
  type MsCategory, type MsGroup, type MsLogRow, type MsPart, type MsPriority, type MsState, type MsSubscription, type MsTenantRow,
} from "../lib/microsoftCoverage";
import { HUB_ISSUE, HUB_STATE, eventHubCoverage, hubCounts, type HubRow } from "../lib/eventHubCoverage";
import "./MicrosoftCoveragePage.css";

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
const SEV_WORD = { good: "", warning: "Warning: ", critical: "Critical: " } as const;
type Tone = "good" | "warning" | "critical";
/** Fixes that only send the reader back to the row's own cells: never lettered and shared. */
const NOT_SHARED = new Set([MS_STATE.partly.fix]);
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

/** A status in words, its tone as a dot and an icon (hidden from screen readers, which hear the word). */
function Sev({ tone, icon = TONE_ICON[tone], label, word }: { tone: Tone; icon?: string; label: ReactNode; word?: boolean }) {
  return (
    <span className={`status-label ${TONE_CLASS[tone]}`}>
      <span aria-hidden="true">{icon} </span>{word && SEV_WORD[tone] && <span className="visually-hidden">{SEV_WORD[tone]}</span>}{label}
    </span>
  );
}

function StateLabel({ state }: { state: MsState }) {
  const s = MS_STATE[state];
  return <Sev tone={s.tone} icon={s.icon} label={s.label} />;
}

/** A link to the Build page's imports, or (outside Splunk, where there is no Build page) its name. */
function BuildLink({ section = "build-azure", children }: { section?: string; children: ReactNode }) {
  if (!IN_SPLUNK) return <span title="In the Delvecat app in Splunk">{children}</span>;
  return <Link to={`/build?tab=imports&section=${section}`}>{children}</Link>;
}

/** A fix's text, with "the Build page" a link to where the import is done. */
function FixText({ text }: { text: string }) {
  const at = text.indexOf("the Build page");
  if (at < 0) return <>{text}</>;
  return <>{text.slice(0, at)}<BuildLink>the Build page</BuildLink>{!IN_SPLUNK && " (in the Delvecat app in Splunk)"}{text.slice(at + "the Build page".length)}</>;
}

/** Long names (sourcetypes, categories, inputs) break at their parts, not anywhere:
 * after ":", "_", "/" and "." and before an inner capital ("ServicePrincipal|SignInLogs"). */
function Brk({ text }: { text: string }) {
  const parts = text.split(/(?<=[:_/.])|(?<=[a-z])(?=[A-Z])/);
  return <>{parts.map((p, i) => <Fragment key={i}>{i > 0 && <wbr />}{p}</Fragment>)}</>;
}

/** A fix shared by rows of one table: its letter, and the id of its line above the table. */
type FixKey = { key: string; id: string; one: boolean };

/** Fixes two or more rows share, lettered: said once above the table, each row points to it.
 * A fix that only says "see the rows" is never shared (it would point back at the row). */
function sharedFixes(fixes: string[], scope: string): Map<string, FixKey> {
  const n = new Map<string, number>();
  for (const f of fixes) if (f && !NOT_SHARED.has(f)) n.set(f, (n.get(f) ?? 0) + 1);
  const many = [...n].filter(([, c]) => c > 1);
  return new Map(many.map(([f], i) => {
    const key = String.fromCharCode(65 + i);
    return [f, { key, id: `ms-fix-${scope}-${key}`, one: many.length === 1 }];
  }));
}

function SharedFixes({ keys, all, of }: { keys: Map<string, FixKey>; all: boolean; of: string }) {
  if (!keys.size) return null;
  const list = [...keys];
  if (list.length === 1) {
    const [f, k] = list[0];
    return <p className="small ms-shared-fix" id={k.id} tabIndex={-1}><strong>{all ? "For each of these:" : `For several of these ${of}:`}</strong> <FixText text={f} /></p>;
  }
  return (
    <div className="small ms-shared-fix">
      <strong>What to do, for several of these {of}</strong> (each row names its letter):
      <ol role="list">{list.map(([f, k]) => <li key={k.key} id={k.id} tabIndex={-1}><span className="ms-fix-key">{k.key}</span><span><FixText text={f} /></span></li>)}</ol>
    </div>
  );
}

/** Priority is not a status: a neutral chip, never a status colour. */
function PriorityChip({ p }: { p: MsPriority }) {
  return <span className="chip ms-priority" title={`How much detections and investigations rely on it: ${MS_PRIORITY[p].label}`}><span className="chip-kind">priority</span><span className="visually-hidden">: </span>{MS_PRIORITY[p].label.toLowerCase()}</span>;
}

const name = (e: { displayName?: string | null; name: string }) => e.displayName ?? e.name;
const fmt = (n: number) => (n >= 100 ? Math.round(n).toLocaleString() : n.toFixed(n < 10 ? 1 : 0));
const ago = (builtAt: string, latest: string) => {
  const h = Math.max(0, Math.floor((Date.parse(builtAt) - Date.parse(latest)) / 3600_000));
  return h < 48 ? `${h} h` : `${Math.floor(h / 24)} days`;
};

type Issue = { label: string; tone: "warning" | "critical"; message: string };

/** Issues as one labelled line each; the explanation opens on demand (and in print). Four or
 * more fold behind "N problems"; a fix shared with other rows is its letter. */
function IssueList({ issues, fix, fixKey }: { issues: Issue[]; fix?: string; fixKey?: FixKey }) {
  if (!issues.length && !fix) return <span className="muted cell-empty">—</span>;
  const list = issues.map((i) => (
    <LazyDetails key={i.label + i.message} className="ms-issue" summary={<Sev tone={i.tone} label={i.label} word />}>
      {() => <p className="ms-issue-text">{i.message}</p>}
    </LazyDetails>
  ));
  const worst: Tone = issues.some((i) => i.tone === "critical") ? "critical" : "warning";
  const then = issues.length ? " ms-then" : "";
  return (
    <div className="small ms-todo">
      {issues.length >= 4
        ? <LazyDetails className="ms-issue ms-issues" summary={<Sev tone={worst} label={`${issues.length} problems`} word />}>{() => <div className="ms-todo">{list}</div>}</LazyDetails>
        : list}
      {fix && (fixKey
        ? (
          <p className={`ms-issue-text ms-see${then}`}>
            {/* On a phone, and to a screen reader, the fix itself: the shared line may be cards away. */}
            <span className="ms-see-ptr">Fix: <button type="button" className="link-btn" onClick={() => jumpToFix(fixKey.id)}>
              {fixKey.one ? "as above" : <>see <strong>{fixKey.key}</strong> above</>}</button></span>
            <span className="ms-see-full"><FixText text={fix} /></span>
          </p>
        )
        : <p className={`ms-issue-text${then}`}><FixText text={fix} /></p>)}
    </div>
  );
}

/** The shared fix in view with its group's heading above it (a sticky header would hide it), then focused. */
function jumpToFix(id: string) {
  const el = document.getElementById(id);
  if (!el) return;
  (el.closest<HTMLElement>(".ms-group") ?? el).scrollIntoView({ behavior: scrollBehavior(), block: "start" });
  if (!el.hasAttribute("tabindex")) el.setAttribute("tabindex", "-1");
  el.focus({ preventScroll: true });
}

const resourceOf = (c: MsCategory) => String((c.entity.properties as { resource?: string } | undefined)?.resource ?? "");

/** Categories grouped by why they are not read (read ones last): seven rows of "not sent to an event hub" become one. */
function categoryGroups(cats: MsCategory[]): { status: string; read: boolean; cats: MsCategory[] }[] {
  const by = new Map<string, { status: string; read: boolean; cats: MsCategory[] }>();
  for (const c of cats) {
    const key = c.read ? "\u0000read" : c.status;
    const g = by.get(key) ?? { status: c.read ? "read" : c.status, read: c.read, cats: [] };
    g.cats.push(c);
    by.set(key, g);
  }
  return [...by.values()].sort((a, b) => Number(a.read) - Number(b.read));
}

function Via({ r }: { r: MsLogRow }) {
  if (!r.inputs.length && !r.categories.length) return <span className="muted cell-empty">—</span>;
  return (
    <ul className="plain-list small">
      {r.inputs.map((i) => (
        <li key={i.id}>
          <Link to={entityPath(i.id)}><Brk text={i.name.replace(/^[^:]+:\/\//, "")} /></Link>
          {i.disabled && <span className="muted"> (disabled)</span>}
          <StackTag instance={i.instance} />
        </li>
      ))}
      {categoryGroups(r.categories).map(({ status, read, cats }) => {
        const shown = cats.slice(0, 3);
        const one = cats.length === 1;
        return (
          <li key={status} title={cats.map((c) => `${c.name} (${resourceOf(c)})`).join("\n")}>
            <span aria-hidden="true">{read ? "✓" : "!"}{"\u00a0"}</span>
            {!one && <span className="muted">{read ? "Read" : status} ({cats.length}): </span>}
            {shown.map((c, i) => <Fragment key={c.entity.id}>{i > 0 && ", "}<Link to={entityPath(c.entity.id)}><Brk text={c.name} /></Link></Fragment>)}
            {cats.length > shown.length && <span className="muted">, +{cats.length - shown.length} more</span>}
            {one && <span className="muted"> ({resourceOf(cats[0])}{read ? "" : `: ${status.toLowerCase()}`})</span>}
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
  // All in one state: the status above says it; the names stay in the title and for screen readers.
  if (parts.every((p) => p.state === parts[0].state)) {
    const names = parts.map((p) => p.name).join(", ");
    return <div className="small muted" title={names}>{read} of {parts.length} {kind}<span className="visually-hidden">: {names}</span></div>;
  }
  // Those not read first; past four, "+N more".
  const order = { absent: 0, notRead: 1, read: 2 } as const;
  const sorted = [...parts].sort((a, b) => order[a.state] - order[b.state]);
  const shown = sorted.slice(0, 4);
  return (
    <div className="small">
      <span className="muted">{read} of {parts.length} {kind}:</span>{" "}
      <span className="chips">
        {shown.map((p) => <span key={p.name} className="chip" title={`${p.name}: ${PART_WORD[p.state]}`}><span aria-hidden="true">{PART_ICON[p.state]}{"\u00a0"}</span><Brk text={p.name} /><span className="visually-hidden">: {PART_WORD[p.state]}</span></span>)}
        {sorted.length > shown.length && <span className="muted small" title={sorted.slice(4).map((p) => `${p.name}: ${PART_WORD[p.state]}`).join("\n")}>+{sorted.length - shown.length} more</span>}
      </span>
    </div>
  );
}

function Landing({ r }: { r: MsLogRow }) {
  if (!r.sourcetypes.length && !r.indexes.length) return <span className="muted cell-empty">—</span>;
  return (
    <span>
      <span className="chips">{r.sourcetypes.map((s) => <code key={s} className="chip"><Brk text={s} /></code>)}</span>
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

/** What DataSeen and HubData show first, as text for the CSV (their sort value is a raw number, or -1). */
function dataText(r: { perDay?: number; events?: number; latest?: string }): string {
  if (r.events === undefined && !r.latest) return "";
  return r.perDay !== undefined ? `${fmt(r.perDay)} a day` : `${(r.events ?? 0).toLocaleString()} events`;
}

/** What Searches shows, as text for the CSV (its sort value is a count, negative when blocked). */
function searchesText(r: MsLogRow): string {
  if (!isCollecting(r.state) && r.needing.length > 0) return `${r.needing.length} detection${r.needing.length === 1 ? " needs" : "s need"} it`;
  if (!r.sourcetypes.length) return "";
  if (!r.searches.length) return `No search reads it${r.needing.length ? `; ${r.needing.length} detection${r.needing.length === 1 ? " names" : "s name"} it` : ""}`;
  return `${r.searches.length} search${r.searches.length === 1 ? "" : "es"}${r.detections ? `, ${r.detections} detection${r.detections === 1 ? "" : "s"}` : ""}`;
}

function Searches({ r, coverage }: { r: MsLogRow; coverage: string }) {
  const blocked = !isCollecting(r.state) && r.needing.length > 0;
  if (blocked) {
    return (
      <span className="small">
        <Sev tone="critical" label={`${r.needing.length} detection${r.needing.length === 1 ? " needs" : "s need"} it`} />
        <ul className="plain-list">
          {r.needing.slice(0, 3).map((d) => <li key={d.id}><Link to={`${entityPath(d.id)}?tab=lineage`}>{name(d)}</Link></li>)}
          {r.needing.length > 3 && <li><Link to={coverage}>and {r.needing.length - 3} more (Coverage)</Link></li>}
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
      {shown.map((r) => <span key={r.log.id} className="chip" title={`${r.log.group}: ${MS_STATE[r.state].label}; priority ${MS_PRIORITY[r.log.priority].label}`}><span aria-hidden="true">{MS_STATE[r.state].icon} </span>{r.log.name}<span className="visually-hidden">: {MS_STATE[r.state].label.toLowerCase()}</span></span>)}
      {rows.length > max && <span className="muted small" title={rows.slice(max).map((r) => r.log.name).join(", ")}>+{rows.length - max} more</span>}
    </span>
  );
}

/** Each tenant's coverage of the key logs: one row a tenant, its gaps named, worst first. */
function TenantTable({ rows, onPick }: { rows: MsTenantRow[]; onPick: (tenantId: string) => void }) {
  return (
    <section>
      <h2 className="visually-hidden ms-print-h2">Tenants</h2>
      <p className="small muted">Which of the key logs each Entra ID tenant sends to Splunk, gaps most important first.</p>
      <details className="small ms-how">
        <summary>How tenants are counted</summary>
        <p className="muted">
          An input counts for the tenant it, or its account, names; a diagnostic setting for the tenant of the Event Hub inputs that read it.
          The score weighs logs by priority (critical 3, high 2, medium 1; partly collected counts half).
          {" "}<BuildLink section="build-azure-tenants">Name tenants on the Build page</BuildLink> to see names here. A change in what a tenant sends shows on
          the <Link to={searchPath({ type: "azureTenant" })}>tenant</Link> and on <Link to="/changes">Changes</Link> after the next build.
        </p>
      </details>
      <DataTable
        label="Tenant coverage"
        csvName="microsoft-coverage-tenants"
        className="mini-table ms-table"
        rows={rows}
        rowKey={(t) => t.tenant.tenantId}
        count={false}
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
  if (s.tone === "good" && worst) return { label: `${s.label}, with ${worst === "critical" ? "serious " : ""}problems`, tone: worst };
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
function EventHubTable({ rows, builtAt, imported, hl }: { rows: HubRow[]; builtAt: string; imported: boolean; hl?: string }) {
  const c = hubCounts(rows);
  const keys = sharedFixes(rows.map((r) => HUB_STATE[r.state].fix), "hubs");
  const all = rows.length > 1 && keys.size === 1 && rows.every((x) => keys.has(HUB_STATE[x.state].fix));
  const measured = rows.some((r) => r.events !== undefined || r.latest);
  return (
    <section>
      <h2 className="visually-hidden ms-print-h2">Event hubs</h2>
      <p className="small muted">
        {c.hubs} event hub{c.hubs === 1 ? "" : "s"}: {c.read} read, {c.unread} not read, {c.withIssues} with problems{measured ? "" : "; events per hub not measured in this build"}.
        {!imported && <> Which logs each one carries is known once the diagnostic settings are <BuildLink>imported on the Build page</BuildLink>.</>}
      </p>
      <details className="small ms-how">
        <summary>How event hubs are matched</summary>
        <p className="muted">
          The event hubs imported diagnostic settings send to, and those Event Hub inputs of the Splunk Add-on for Microsoft Cloud Services
          read, matched by namespace and event hub name. Events per hub are counted by the source the add-on gives them
          (<code>eventhub://namespace/hub;</code>), when the build has the <em>Events per Azure event hub</em> part.
        </p>
      </details>
      <SharedFixes keys={keys} all={all} of="event hubs" />
      <DataTable
        label="Event hubs"
        csvName="microsoft-coverage-event-hubs"
        className="mini-table ms-table ms-hubs-table"
        rows={rows}
        rowKey={(r) => r.key}
        rowClassName={(r) => (hl && r.readers.some((i) => i.id === hl) ? "row-selected" : undefined)}
        count={false}
        initialSort={{ column: 1, dir: "ascending" }}
        columns={[
          { label: "Event hub", className: "ms-hc-name ms-name-col", value: (r) => `${r.namespace}/${r.hub}`, render: (r) => (
            <span>
              {r.entities[0] ? <Link to={entityPath(r.entities[0].id)}><strong>{r.hub}</strong></Link> : <strong>{r.hub}</strong>}
              <div className="muted small">namespace {r.namespace}</div>
            </span>
          ) },
          { label: "Status", className: "ms-hc-status", value: (r) => SEVERITY_ORDER[hubLabel(r).tone] * 10 - r.issues.length, csv: (r) => hubLabel(r).label, render: (r) => {
            const s = hubLabel(r);
            return <Sev tone={s.tone} label={s.label} />;
          } },
          { label: "Sent by", className: "ms-hc-sent", value: (r) => r.settings.length, render: (r) => {
            if (!r.settings.length) return <span className="muted small">{imported ? "No imported setting" : "Not known"}</span>;
            return (
              <span className="small">
                {r.settings.length} setting{r.settings.length === 1 ? "" : "s"}{r.resources.length > 0 && <>: {r.resources.slice(0, 3).map((x, i) => <Fragment key={x}>{i > 0 && ", "}<Brk text={x} /></Fragment>)}{r.resources.length > 3 && `, and ${r.resources.length - 3} more`}</>}
                {r.logs.length > 0 && <div className="chips ms-block-chips">{r.logs.map((l) => <span key={l.id} className="chip" title={`${l.group}; priority ${MS_PRIORITY[l.priority].label}; categories ${r.categories.join(", ")}`}>{l.name}</span>)}</div>}
                {!r.logs.length && r.categories.length > 0 && <div className="muted">{r.categories.join(", ")}</div>}
              </span>
            );
          } },
          { label: "Read by", className: "ms-hc-read ms-reader-col", value: (r) => r.readers.map((i) => i.name).join("; "), noSort: true, render: (r) => r.readers.length ? (
            <ul className="plain-list small">
              {r.readers.map((i) => (
                <li key={i.id}>
                  <Link to={entityPath(i.id)}><Brk text={i.name.replace(/^[^:]+:\/\//, "")} /></Link>
                  {r.state === "otherNamespace" ? <span className="muted"> (namespace {i.namespace})</span> : <span className="muted nowrap"> group {i.consumerGroup || "$Default"}</span>}
                  {i.disabled && <span className="muted"> (disabled)</span>}
                  <StackTag instance={i.instance} />
                </li>
              ))}
            </ul>
          ) : <span className="muted small">No input</span> },
          { label: "Lands in", className: "ms-hc-lands", value: (r) => [...r.indexes, ...r.sourcetypes].join(" "), render: (r) => r.indexes.length
            ? <span className="small"><span className="chips">{r.sourcetypes.map((x) => <code key={x} className="chip"><Brk text={x} /></code>)}</span><div className="muted">index {r.indexes.join(", ")}</div></span>
            : <span className="muted cell-empty">—</span> },
          ...(measured ? [{ label: "Data", className: "ms-hc-data ms-data-col", value: (r: HubRow) => r.perDay ?? r.events ?? -1, csv: dataText, render: (r: HubRow) => <HubData r={r} builtAt={builtAt} /> }] : []),
          { label: "What to do", className: "ms-hc-todo ms-todo-col", value: (r) => [...r.issues.map((i) => i.message), HUB_STATE[r.state].fix].join(" "), noSort: true,
            render: (r) => {
              const fix = HUB_STATE[r.state].fix || undefined;
              return <IssueList issues={r.issues.map((i) => ({ label: HUB_ISSUE[i.issue], tone: i.tone, message: i.message }))} fix={all ? undefined : fix} fixKey={fix ? keys.get(fix) : undefined} />;
            } },
        ]}
      />
    </section>
  );
}

/** Whether an input collects a log: directly, or as an Event Hub input reading one of its categories. */
const collects = (r: MsLogRow, id: string) => r.inputs.some((i) => i.id === id) || r.categories.some((c) => c.readerIds.includes(id));

type SubRow = MsSubscription & { stacks: string[] };
const ACTIVITY_ORDER = { collected: 0, disabled: 1, missing: 2 } as const;

/** One row per subscription id: the stacks that name it as tags, the best activity log state of any. */
function mergeSubscriptions(subs: MsSubscription[]): SubRow[] {
  const by = new Map<string, SubRow>();
  for (const s of subs) {
    const k = s.entity.name.toLowerCase();
    const g = by.get(k);
    if (!g) { by.set(k, { ...s, stacks: [s.entity.instance] }); continue; }
    g.stacks = [...new Set([...g.stacks, s.entity.instance])];
    g.tenants = [...new Set([...g.tenants, ...s.tenants])].sort();
    g.tenantIds = [...new Set([...g.tenantIds, ...s.tenantIds])].sort();
    g.services = [...new Set([...g.services, ...s.services])].sort();
    g.inputs = [...g.inputs, ...s.inputs];
    if (ACTIVITY_ORDER[s.activityLog] < ACTIVITY_ORDER[g.activityLog]) g.activityLog = s.activityLog;
  }
  return [...by.values()];
}

/** One group of key logs, on the grid every group shares; fixes several rows share are said once, above. */
function LogGroup({ group, rows, builtAt, coverage, hl }: { group: MsGroup; rows: MsLogRow[]; builtAt: string; coverage: string; hl?: string }) {
  const slug = group.toLowerCase().replace(/\W+/g, "-");
  const keys = sharedFixes(rows.map((r) => r.fix), slug);
  const all = rows.length > 1 && keys.size === 1 && rows.every((r) => keys.has(r.fix));
  const measured = rows.some((r) => r.events !== undefined || r.latest);
  return (
    <section className="ms-group" id={`ms-group-${slug}`}>
      <h3>{GROUP_TITLE[group]} <span className="ms-h-count"><span aria-hidden="true">· </span>{rows.length} log{rows.length === 1 ? "" : "s"}</span></h3>
      <SharedFixes keys={keys} all={all} of="logs" />
      <DataTable
        label={`${GROUP_TITLE[group]} logs`}
        csvName={`microsoft-coverage-${group.toLowerCase().replace(/\W+/g, "-")}`}
        className={`mini-table ms-table ms-logs-table${measured ? "" : " no-data"}`}
        rows={rows}
        rowKey={(r) => r.log.id}
        rowClassName={(r) => (hl && collects(r, hl) ? "row-selected" : undefined)}
        count={false}
        initialSort={{ column: 1, dir: "ascending" }}
        columns={[
          { label: "Log", className: "ms-c-log ms-name-col", value: (r) => r.log.name, render: (r) => <><strong>{r.log.name}</strong> <PriorityChip p={r.log.priority} /><div className="muted small">{r.log.why}</div></> },
          { label: "Status", className: "ms-c-status", value: (r) => STATE_ORDER[r.state] * 10 - MS_PRIORITY[r.log.priority].weight, csv: (r) => MS_STATE[r.state].label, render: (r) => <><StateLabel state={r.state} /><Parts parts={r.parts} /></> },
          { label: "Collected through", className: "ms-c-via", value: (r) => [...r.inputs.map((i) => i.name), ...r.categories.map((c) => c.name)].join("; "), render: (r) => <Via r={r} />, noSort: true },
          { label: "Lands in", className: "ms-c-lands", value: (r) => [...r.sourcetypes, ...r.indexes].join(" "), render: (r) => <Landing r={r} /> },
          ...(measured ? [{ label: "Data", className: "ms-c-data ms-data-col", value: (r: MsLogRow) => r.perDay ?? r.events ?? -1, csv: dataText, render: (r: MsLogRow) => <DataSeen r={r} builtAt={builtAt} /> }] : []),
          { label: "Used by", className: "ms-c-used ms-used-col", title: "Searches and detections that read it, or detections that need it", value: (r) => (isCollecting(r.state) ? r.searches.length : -r.needing.length), csv: searchesText, render: (r) => <Searches r={r} coverage={coverage} /> },
          { label: "What to do", className: "ms-c-todo ms-todo-col", noSort: true, value: (r) => [...r.issues.map((i) => i.message), r.fix].join(" "),
            render: (r) => <IssueList issues={r.issues.map((i) => ({ label: MS_ISSUE[i.issue], tone: i.tone, message: i.message }))} fix={all ? undefined : r.fix || undefined} fixKey={r.fix ? keys.get(r.fix) : undefined} /> },
        ]}
      />
    </section>
  );
}

/** Microsoft cloud log coverage (preview): which key Entra ID, Microsoft 365, Defender and
 * Azure logs Splunk collects, whether they work, and what the gaps cost. */
export function MicrosoftCoveragePage() {
  const { catalog } = useCatalog();
  const { scope, setScope, full } = useCatalogState();
  const [params, update] = useUrlState();
  const [, setParams] = useHistoryParams();
  /** An input to point at (from a finding about it): its rows are marked and scrolled to. */
  const askedInput = params.get("input");
  const marked = askedInput ? catalog.byId.get(askedInput) : undefined;
  const hl = marked?.id;
  const note = useRef<HTMLParagraphElement>(null);
  // Set by a tile: once the note for the new filter is drawn, it is scrolled to and focused.
  const jumpPending = useRef(false);
  const printing = usePrinting();
  const stacks = useMemo(() => {
    const withMs = new Set(catalog.ofType("input").filter((e) => (e.properties as { microsoft?: unknown } | undefined)?.microsoft).map((e) => e.instance));
    return catalog.bundle.instances.filter((i) => withMs.has(i.id));
  }, [catalog]);
  const askedStack = params.get("stack");
  const stack = stacks.some((s) => s.id === askedStack) ? askedStack! : "";
  const state = oneOf(params.get("state"), STATES, "all");
  useEffect(() => {
    if (!jumpPending.current) return;
    jumpPending.current = false;
    // The tiles stay in view (which filter is on), the note under them takes the focus.
    document.querySelector<HTMLElement>(".ms-panel .tiles")?.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
    note.current?.focus({ preventScroll: true });
  }, [state]);
  const tenants = useMemo(() => msTenants(catalog, stack), [catalog, stack]);
  const tenant = tenants.find((t) => t.tenantId === params.get("tenant")?.toLowerCase());
  const cov = useMemo(() => microsoftCoverage(catalog, stack, tenant?.tenantId ?? ""), [catalog, stack, tenant]);
  const byTenant = useMemo(() => tenantCoverage(catalog, stack), [catalog, stack]);
  const subsAll = useMemo(() => msSubscriptions(catalog, stack), [catalog, stack]);
  const subs = useMemo(() => mergeSubscriptions(tenant ? subsAll.filter((s) => s.tenantIds.includes(tenant.tenantId)) : subsAll), [subsAll, tenant]);
  const addOns = useMemo(() => msAddOns(catalog, stack), [catalog, stack]);
  const retired = useMemo(() => msRetired(catalog, stack), [catalog, stack]);
  const hubs = useMemo(() => eventHubCoverage(catalog, stack, tenant?.tenantId ?? ""), [catalog, stack, tenant]);
  const builtAt = catalog.bundle.generatedAt ?? new Date().toISOString();
  const coverage = `/coverage?${stack ? `stack=${encodeURIComponent(stack)}&` : ""}at=blocked`;
  const unnamed = tenants.some((t) => t.label === t.tenantId);

  // Tabs shown only when they have something; the logs always. A tab's name is its heading's.
  const views: [View, string, number | undefined][] = [
    ["logs", "Key logs", undefined],
    ...(!tenant && byTenant.length > 1 ? [["tenants", "Tenants", byTenant.length] as [View, string, number]] : []),
    ...(hubs.length ? [["hubs", "Event hubs", hubs.length] as [View, string, number]] : []),
    ...(subs.length ? [["subscriptions", "Azure subscriptions", subs.length] as [View, string, number]] : []),
    ...(addOns.length || retired.length ? [["addons", "Add-ons", addOns.length] as [View, string, number]] : []),
  ];
  const asked = oneOf(params.get("view"), VIEWS, "logs");
  const view: View = views.some(([v]) => v === asked) ? asked : "logs";

  // The address says what is shown: a tab, tenant or filter this view ignores is dropped
  // (replacing the entry, so back still works), and a shared link opens the same page.
  const paramText = params.toString();
  useEffect(() => {
    const next = new URLSearchParams(paramText);
    if (next.has("view") && next.get("view") !== (view === "logs" ? null : view)) next.delete("view");
    if (next.has("tenant") && !tenant) next.delete("tenant");
    if (next.has("state") && (view !== "logs" || state === "all" || next.get("state") !== state)) next.delete("state");
    if (next.has("input") && !marked) next.delete("input");
    if (next.toString() !== paramText) setParams(next, { replace: true });
  }, [paramText, view, tenant, state, marked, setParams]);

  // An input asked for: its first row in view, once.
  const shownInput = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (!hl || shownInput.current === hl) return;
    shownInput.current = hl;
    requestAnimationFrame(() => jumpTo(document.querySelector<HTMLElement>(".ms-panel tr.row-selected")));
  }, [hl, view]);

  // A link asked for a stack this page cannot show: say why, rather than show other numbers silently.
  const everyStack = full.status === "ready" ? full.catalog.bundle.instances : catalog.bundle.instances;
  const stackName = (id: string) => everyStack.find((i) => i.id === id)?.name ?? id;
  const shownHere = catalog.bundle.instances.some((i) => i.id === askedStack);
  const inCatalog = everyStack.some((i) => i.id === askedStack);
  const stackHidden = askedStack && !stack && (
    <p className="notice">
      {shownHere
        ? <>The stack <strong>{stackName(askedStack)}</strong> has no Microsoft add-on inputs: showing {stacks.length ? "every stack that has" : "what there is"}.</>
        : inCatalog
          ? <>This link asked for the stack <strong>{stackName(askedStack)}</strong>, which the stack picker at the top leaves out{scope ? <> (it shows <strong>{stackName(scope)}</strong>)</> : null}.</>
          : <>This link asked for a stack, <strong>{askedStack}</strong>, that is not in this catalog: showing all stacks.</>}
      {!shownHere && inCatalog && scope && <> <button type="button" className="link-btn" onClick={() => setScope("")}>Show all stacks</button></>}
    </p>
  );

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
          <button type="button" className="btn btn-small" onClick={() => window.print()}>Print report</button>
        </div>
      )}
    </div>
  );

  if (!stacks.length) {
    return (
      <div className="stack">
        {heading}
        {stackHidden}
        <p className="notice">
          No input of a Microsoft add-on (Cloud Services, Office 365, Microsoft Azure, Microsoft Security) is on the stacks shown, so there is
          nothing to measure here: every key log would read as not collected.
          {scope ? <> The stack picker at the top shows <strong>{stackName(scope)}</strong>; another stack may collect them.{!(stackHidden && !shownHere && inCatalog) && <> <button type="button" className="link-btn" onClick={() => setScope("")}>Show all stacks</button></>}</> : null}
        </p>
      </div>
    );
  }

  const counts = msCounts(cov.rows);
  const score = msScore(cov.rows);
  const withIssues = cov.rows.filter((r) => r.issues.length);
  // Each detection once, however many of its logs are missing.
  const blocked = new Set(cov.rows.filter((r) => !isCollecting(r.state)).flatMap((r) => r.needing.map((d) => d.id))).size;
  const rows = cov.rows.filter((r) => matches(r, state));
  const pick = (s: StateFilter) => {
    update({ state: s === state || s === "all" ? null : s });
    // The table is below the tiles: bring the filter note (what is shown now) into view and focus.
    if (s !== "all" && s !== state) jumpPending.current = true;
  };
  // A tile with nothing to show filters nothing (unless it is the filter applied, to undo it).
  const tile = (s: Exclude<StateFilter, "all">, n: number) => (n || state === s
    ? { onClick: () => pick(s), active: state === s, title: state === s ? "Show all logs" : "Show only these (again to show all)" }
    : {});
  const notReaching = counts.notRead + counts.disabled;
  const groupsShown = MS_GROUPS.map((g) => [g, rows.filter((r) => r.log.group === g).length] as const).filter(([, n]) => n > 0);
  const measuredAny = cov.rows.some((r) => r.events !== undefined || r.latest);
  // The state filter is the Key logs tab's: it does not ride along to tabs it does not filter.
  const tab = (v: View) => update({ view: v === "logs" ? null : v, ...(v === "logs" ? {} : { state: null }) });

  const section = (v: View): ReactNode => {
    if (v === "tenants") return <TenantTable rows={byTenant} onPick={(t) => update({ tenant: t, state: null, view: null })} />;
    if (v === "hubs") return <EventHubTable rows={hubs} builtAt={builtAt} imported={cov.settingsImported} hl={hl} />;
    if (v === "subscriptions") {
      return (
        <section>
          <h2 className="visually-hidden ms-print-h2">Azure subscriptions</h2>
          <p className="small muted">
            {subs.length} subscription{subs.length === 1 ? "" : "s"} Microsoft inputs name, and whether an enabled Azure activity log input reads each one.
            {unnamed && <> <BuildLink section="build-azure-tenants">Name tenants on the Build page</BuildLink> to see names, not ids.</>}
          </p>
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
            count={false}
            columns={[
              { label: "Subscription", value: (s) => name(s.entity), render: (s) => <span><Link to={entityPath(s.entity.id)}>{name(s.entity)}</Link> {s.stacks.map((x) => <StackTag key={x} instance={x} />)}</span> },
              { label: "Tenant", value: (s) => s.tenants.join(", ") || "—", render: (s) => s.tenants.length ? <span className="small">{s.tenants.join(", ")}</span> : <span className="muted cell-empty">—</span> },
              { label: "Activity log", value: (s) => s.activityLog, render: (s) => <StateLabel state={s.activityLog === "collected" ? "collected" : s.activityLog === "disabled" ? "disabled" : "missing"} /> },
              { label: "Read by", value: (s) => s.services.join(", "), render: (s) => s.services.length ? <span className="small">{s.services.join(", ")}</span> : <span className="muted cell-empty">—</span> },
            ]}
          />
        </section>
      );
    }
    if (v === "addons") {
      // One line per retired input name and problem, its stacks as tags.
      const retiredRows = [...retired.reduce((m, r) => {
        const k = `${r.input.name}\u0000${r.message}`;
        const g = m.get(k) ?? { name: r.input.name, message: r.message, inputs: [] as typeof r.input[] };
        g.inputs.push(r.input);
        return m.set(k, g);
      }, new Map<string, { name: string; message: string; inputs: (typeof retired)[number]["input"][] }>()).values()];
      return (
        <section>
          <h2 className="visually-hidden ms-print-h2">Add-ons</h2>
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
              count={false}
              columns={[
                { label: "Add-on", value: (a) => a.name, render: (a) => <span><strong>{a.name}</strong><div className="muted small"><code>{a.folder}</code></div></span> },
                { label: "Version", value: (a) => a.versions.map((v) => v.version ?? "").join(" "), render: (a) => a.versions.every((v) => !v.app)
                  ? <span className="small"><span className="muted">not catalogued</span> {a.versions.map((v) => <StackTag key={v.stack} instance={v.stack} />)}</span>
                  : (
                    <ul className="plain-list small">{a.versions.map((v) => (
                      <li key={v.stack}>{v.app ? <Link to={entityPath(v.app.id)}>{v.version ?? "unknown"}</Link> : <span className="muted">not catalogued</span>} <StackTag instance={v.stack} /></li>
                    ))}</ul>
                  ) },
                { label: "Enabled inputs", value: (a) => a.inputs },
                { label: "To do", className: "ms-todo-col", value: (a) => a.problems.join(" "), render: (a) => a.problems.length
                  ? <div className="small">{a.problems.map((p) => <p key={p} className="ms-issue-text"><Sev tone="warning" label="Action" word /> {p}</p>)}</div>
                  : <span className="muted cell-empty">—</span> },
              ]}
            />
          )}
          {retiredRows.length > 0 && (
            <>
              <h3>Inputs on retired APIs or add-ons</h3>
              <ul className="plain-list ms-retired">
                {retiredRows.map((r) => (
                  <li key={r.name + r.message}>
                    <Sev tone="warning" label="Retired" word />
                    <span>
                      <Link to={entityPath(r.inputs[0].id)}><Brk text={r.name} /></Link>{" "}
                      {r.inputs.map((i) => <StackTag key={i.id} instance={i.instance} />)}
                      <span className="small muted ms-retired-why">{r.message}</span>
                    </span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
      );
    }
    // The tiles count and filter the key logs only, so they sit in this tab.
    return (
      <>
        <h2 className="visually-hidden ms-print-h2">Key logs</h2>
        <StatTiles label="Key Microsoft cloud logs">
          <StatTile value={score} unit="%" label="coverage score" note="weighted by priority" severity={score < 50 ? "critical" : score < 80 ? "warning" : undefined} />
          <StatTile value={counts.collected} of={cov.rows.length} label="collected" {...tile("collected", counts.collected)} />
          <StatTile value={counts.partly} label="partly collected" severity={counts.partly ? "warning" : undefined} {...tile("partly", counts.partly)} />
          <StatTile value={notReaching} label="not reaching Splunk" severity={counts.notRead ? "critical" : counts.disabled ? "warning" : undefined} {...tile("notReaching", notReaching)}
            note={counts.disabled ? `${counts.disabled} input disabled` : undefined} />
          <StatTile value={counts.missing} label="not collected" severity={counts.missing ? "critical" : undefined} {...tile("missing", counts.missing)}
            note={blocked ? `${blocked} detection${blocked === 1 ? " needs" : "s need"} them` : undefined} />
          <StatTile value={withIssues.length} label="collected, with problems" severity={withIssues.length ? "warning" : undefined} {...tile("issues", withIssues.length)} />
        </StatTiles>
        {cov.hubInputs > 0 && !cov.settingsImported && (
          <p className="notice">
            {cov.hubInputs} Event Hub input{cov.hubInputs === 1 ? " reads" : "s read"} Azure logs, but which logs flow through them is not known:
            {" "}<BuildLink>import the Azure diagnostic settings on the Build page</BuildLink> to count Entra ID, Defender and resource logs sent to event hubs.
          </p>
        )}
        {/* Focus moves here when a tile is chosen, which announces it: no live region as well. */}
        {state !== "all" && (
          <p className="small ms-filter-note" ref={note} tabIndex={-1}>
            Showing logs {FILTER_TEXT[state]}: {rows.length} of {cov.rows.length}. <button type="button" className="link-btn" onClick={() => pick("all")}>Show all</button>
          </p>
        )}
        {/* A long tab: where each group starts, with what the filter leaves in it. */}
        {groupsShown.length > 1 && (
          <nav className="small ms-group-index print-hide" aria-label="Groups of key logs">
            {groupsShown.map(([g, n], i) => (
              <Fragment key={g}>{i > 0 && <span aria-hidden="true"> · </span>}
                <button type="button" className="link-btn" onClick={() => jumpTo(document.getElementById(`ms-group-${g.toLowerCase().replace(/\W+/g, "-")}`))}>{GROUP_TITLE[g]} <span className="muted">({n})</span></button>
              </Fragment>
            ))}
            {!measuredAny && <span className="muted"> · events per log not measured in this build</span>}
          </nav>
        )}
        {MS_GROUPS.map((g) => {
          const these = rows.filter((r) => r.log.group === g);
          return these.length ? <LogGroup key={g} group={g} rows={these} builtAt={builtAt} coverage={coverage} hl={hl} /> : null;
        })}
        {!rows.length && <p className="muted">No log matches.</p>}
      </>
    );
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
            The score weighs logs by priority (critical 3, high 2, medium 1; partly collected counts half).
          </p>
        </details>
      </div>
      {stackHidden}

      {(stacks.length > 1 || tenants.length > 0) && (
        <div className="filters sched-pick print-hide ms-filters">
          {stacks.length > 1 && (
            <label>Stack{" "}
              <select value={stack} onChange={(e) => {
                const next = e.target.value;
                // A tenant the new stack does not have would be ignored: drop it.
                const keep = tenant && msTenants(catalog, next).some((t) => t.tenantId === tenant.tenantId);
                update({ stack: next || null, ...(keep ? {} : { tenant: null }) });
              }}>
                <option value="">All stacks</option>
                {byLabel(stacks, (s) => s.name).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </select>
            </label>
          )}
          {tenants.length > 0 && (
            <label>Tenant{" "}
              <select value={tenant?.tenantId ?? ""} onChange={(e) => update({ tenant: e.target.value || null })}>
                <option value="">All tenants</option>
                {byLabel(tenants, (t) => t.label).map((t) => <option key={t.tenantId} value={t.tenantId}>{t.label}</option>)}
              </select>
            </label>
          )}
          {unnamed && IN_SPLUNK && <Link className="small ms-name-tenants" to="/build?tab=imports&section=build-azure-tenants">Name tenants</Link>}
        </div>
      )}
      {tenant && (
        <p className="small">
          Showing the key logs of the tenant <Link to={entityPath(tenant.entities[0].id)}><strong>{tenant.label}</strong></Link>.
          {cov.unknownTenant > 0 && <> {cov.unknownTenant} Microsoft input{cov.unknownTenant === 1 ? " names" : "s name"} no tenant and {cov.unknownTenant === 1 ? "is" : "are"} left out.</>}
          {cov.unknownTenantCategories > 0 && <> {cov.unknownTenantCategories} diagnostic categor{cov.unknownTenantCategories === 1 ? "y goes" : "ies go"} to event hubs no input reads, so {cov.unknownTenantCategories === 1 ? "its" : "their"} tenant is not known: see them with all tenants.</>}
          {" "}<button type="button" className="link-btn" onClick={() => update({ tenant: null })}>Show all tenants</button>
        </p>
      )}

      {marked && (view === "logs" || view === "hubs") && (
        <p className="small ms-marked">
          {view === "hubs"
            ? (hubs.some((r) => r.readers.some((i) => i.id === marked.id))
              ? <>Marked: the event hubs <Link to={entityPath(marked.id)}><strong><Brk text={marked.name} /></strong></Link> reads.</>
              : <>The input <Link to={entityPath(marked.id)}><strong><Brk text={marked.name} /></strong></Link> reads none of these event hubs.</>)
            : (cov.rows.some((r) => collects(r, marked.id))
              ? <>Marked: the logs <Link to={entityPath(marked.id)}><strong><Brk text={marked.name} /></strong></Link> collects{rows.some((r) => collects(r, marked.id)) ? "" : " (the filter hides them)"}.</>
              : <>The input <Link to={entityPath(marked.id)}><strong><Brk text={marked.name} /></strong></Link> collects none of the key logs.</>)}
          {" "}<button type="button" className="link-btn" onClick={() => update({ input: null })}>Clear</button>
        </p>
      )}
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
      <div id="ms-panel" role={views.length > 1 ? "tabpanel" : undefined} aria-labelledby={views.length > 1 ? `ms-tab-${view}` : undefined} className="ms-panel">
        {/* A printed report has every section, not only the open tab. */}
        {printing ? views.map(([v]) => <Fragment key={v}>{section(v)}</Fragment>) : section(view)}
      </div>
    </div>
  );
}
