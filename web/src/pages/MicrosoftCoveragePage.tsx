import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useCatalog } from "../lib/CatalogContext";
import { DataTable } from "../components/DataTable";
import { StackTag } from "../components/StackTag";
import { StatTile, StatTiles } from "../components/StatTile";
import { entityPath, searchPath } from "../lib/routes";
import { useUrlState } from "../lib/urlState";
import { oneOf } from "../lib/params";
import { MS_GROUPS, MS_STATE, microsoftCoverage, msCounts, type MsLogRow, type MsState } from "../lib/microsoftCoverage";

const STATES = ["all", "collected", "partly", "notRead", "disabled", "missing"] as const;
const TONE_CLASS = { good: "status-good", warning: "status-warning", critical: "status-critical" } as const;

function StateLabel({ state }: { state: MsState }) {
  const s = MS_STATE[state];
  return <span className={`status-label ${TONE_CLASS[s.tone]}`}>{s.icon} {s.label}</span>;
}

const name = (e: { displayName?: string | null; name: string }) => e.displayName ?? e.name;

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

function Searches({ r }: { r: MsLogRow }) {
  if (!r.sourcetypes.length) return <span className="muted">—</span>;
  if (!r.searches.length) return <span className="muted">No search reads it</span>;
  const shown = r.searches.slice(0, 3);
  return (
    <span>
      {r.searches.length} search{r.searches.length === 1 ? "" : "es"}{r.detections ? `, ${r.detections} detection${r.detections === 1 ? "" : "s"}` : ""}
      <ul className="plain-list small">
        {shown.map((s) => <li key={s.id}><Link to={entityPath(s.id)}>{name(s)}</Link></li>)}
        {r.searches.length > shown.length && <li className="muted">and {r.searches.length - shown.length} more</li>}
      </ul>
      {r.sharedSourcetype && <span className="muted small" title="Every log an Event Hub input reads has the same sourcetype">Shared Event Hub sourcetype: some may be for other logs.</span>}
    </span>
  );
}

/** Microsoft cloud log coverage (preview): which key Entra ID, Microsoft 365, Defender and
 * Azure logs Splunk collects, how, and which searches use them. */
export function MicrosoftCoveragePage() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const stacks = useMemo(() => {
    const withMs = new Set(catalog.ofType("input").filter((e) => (e.properties as { microsoft?: unknown } | undefined)?.microsoft).map((e) => e.instance));
    return catalog.bundle.instances.filter((i) => withMs.has(i.id));
  }, [catalog]);
  const stack = stacks.some((s) => s.id === params.get("stack")) ? params.get("stack")! : "";
  const state = oneOf(params.get("state"), STATES, "all");
  const cov = useMemo(() => microsoftCoverage(catalog, stack), [catalog, stack]);
  const counts = msCounts(cov.rows);
  const rows = cov.rows.filter((r) => state === "all" || r.state === state);
  const pick = (s: (typeof STATES)[number]) => update({ state: s === state || s === "all" ? null : s });

  return (
    <div className="stack">
      <div>
        <h1>Microsoft cloud log coverage <span className="badge" title="A first version: tell us what it gets wrong">Preview</span></h1>
        <p className="lede">
          Which key Microsoft cloud logs Splunk collects: through the inputs of the Microsoft add-ons, or through Azure
          diagnostic settings streamed to an event hub an Event Hub input reads. For each log: how it is collected,
          where it lands, and which searches use it. From the catalog only; nothing is asked of Azure or Microsoft 365.
        </p>
      </div>

      {stacks.length > 1 && (
        <div className="filters sched-pick">
          <label>Stack{" "}
            <select value={stack} onChange={(e) => update({ stack: e.target.value || null })}>
              <option value="">All stacks</option>
              {stacks.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </label>
        </div>
      )}

      <StatTiles label="Microsoft cloud logs">
        <StatTile value={counts.collected} of={cov.rows.length} label="collected" onClick={() => pick("collected")} active={state === "collected"} />
        <StatTile value={counts.partly} label="partly collected" severity={counts.partly ? "warning" : undefined} onClick={() => pick("partly")} active={state === "partly"} />
        <StatTile value={counts.notRead + counts.disabled} label="not reaching Splunk, or input disabled" severity={counts.notRead + counts.disabled ? "warning" : undefined}
          onClick={() => pick(counts.notRead ? "notRead" : "disabled")} active={state === "notRead" || state === "disabled"} />
        <StatTile value={counts.missing} label="not collected" severity={counts.missing ? "critical" : undefined} onClick={() => pick("missing")} active={state === "missing"} />
        <StatTile value={cov.inputs.length} label="Microsoft add-on inputs" to={searchPath({ type: "input", q: "microsoft" })} note="every service" />
      </StatTiles>

      {cov.hubInputs > 0 && !cov.settingsImported && (
        <p className="notice">
          {cov.hubInputs} Event Hub input{cov.hubInputs === 1 ? " reads" : "s read"} Azure logs, but which logs flow through them is not known:
          {" "}<Link to="/build">import the Azure diagnostic settings on the Build page</Link> to count Entra ID and resource logs sent to event hubs.
        </p>
      )}
      {state !== "all" && (
        <p className="small">Showing logs that are {MS_STATE[state].label.toLowerCase()}. <button type="button" className="link-btn" onClick={() => pick("all")}>Show all</button></p>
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
                { label: "Log", value: (r) => r.log.name, render: (r) => <><strong>{r.log.name}</strong><div className="muted small">{r.log.why}</div></> },
                { label: "Status", value: (r) => MS_STATE[r.state].label, render: (r) => <StateLabel state={r.state} /> },
                { label: "Collected through", value: (r) => [...r.inputs.map((i) => i.name), ...r.categories.map((c) => c.name)].join("; "), render: (r) => <Via r={r} />, noSort: true },
                { label: "Sourcetype and index", value: (r) => [...r.sourcetypes, ...r.indexes].join(" "), render: (r) => r.sourcetypes.length || r.indexes.length ? (
                  <span>{r.sourcetypes.map((s) => <code key={s} className="chip">{s}</code>)}{r.indexes.length ? <div className="small muted">index {r.indexes.join(", ")}</div> : null}</span>
                ) : <span className="muted">—</span> },
                { label: "Events seen", value: (r) => r.events ?? -1, render: (r) => r.events === undefined ? <span className="muted">Not measured</span> : r.events.toLocaleString() },
                { label: "Searches", value: (r) => r.searches.length, render: (r) => <Searches r={r} /> },
                { label: "What to do", value: (r) => r.fix, render: (r) => r.fix ? <span className="small">{r.fix}</span> : <span className="muted">—</span> },
              ]}
            />
          </section>
        );
      })}
      {!rows.length && <p className="muted">No log is {MS_STATE[state as MsState]?.label.toLowerCase()}.</p>}
    </div>
  );
}
