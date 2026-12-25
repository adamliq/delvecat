import { Link, useParams } from "react-router-dom";
import { DataTable } from "../components/DataTable";
import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { commandsOf, customRisk, RISKY_COMMANDS, WRITING_COMMANDS } from "../lib/commands";
import { splTitleClass, typeLabel } from "../lib/labels";
import { entityPath, searchPath } from "../lib/routes";
import { inOrder } from "../lib/order";

/** One command, built-in or custom: what it is, whether it is risky, and every search that
 * runs it (with the stack it runs on). */
export function CommandPage() {
  const { catalog } = useCatalog();
  const name = useParams().name ?? "";
  const searches = catalog.entities.filter((e) => commandsOf(e).includes(name));
  const custom = new Map<string, Entity>(); // stack -> the custom command of this name there
  for (const c of catalog.ofType("searchCommand")) if (c.name === name) custom.set(c.instance, c);
  const risk = RISKY_COMMANDS[name] ?? (WRITING_COMMANDS[name] ? `${WRITING_COMMANDS[name]} (risky outside scheduled searches)` : undefined) ?? [...custom.values()].map(customRisk).find(Boolean);
  const stacks = new Set(searches.map((s) => s.instance));
  const multi = catalog.bundle.instances.length > 1;
  const stackName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;

  return (
    <div className="stack">
      <div>
        <p className="muted small"><Link to="/insights">Insights</Link> · command</p>
        <h1><code>{name}</code></h1>
        <p className="lede">
          {custom.size ? <>Custom search command{custom.size > 1 ? ` on ${custom.size} stacks` : ""}: {[...custom.values()].map((c, i) => (
            <span key={c.id}>{i > 0 && ", "}<Link to={entityPath(c.id)}>{c.app ?? c.name}{multi ? ` (${stackName(c.instance)})` : ""}</Link></span>
          ))}.</> : searches.length || RISKY_COMMANDS[name] || WRITING_COMMANDS[name] ? <>Built-in Splunk command.</>
            // A typed or old link: nothing in the catalog says what this name is.
            : <>No search or custom command in the catalog has this name.</>}{" "}
          Run by {searches.length.toLocaleString()} search{searches.length === 1 ? "" : "es"}{multi && stacks.size ? ` on ${stacks.size} stack${stacks.size === 1 ? "" : "s"}` : ""}.
        </p>
        {risk && <p className="notice"><strong>! Risky:</strong> it {risk}.{searches.length > 0 && " Check that the searches below are still wanted and that only the right roles can edit them."}</p>}
      </div>
      {searches.length === 0 ? (
        <p className="muted">No search in the catalog runs this command.</p>
      ) : (
        <DataTable
          rows={searches}
          rowKey={(s) => s.id}
          csvName={`delvecat-command-${name}.csv`}
          columns={[
            { label: "Search", value: (s) => s.displayName ?? s.name, render: (s) => <Link to={entityPath(s.id)} className={splTitleClass(s)}>{s.displayName ?? s.name}</Link> },
            { label: "Type", value: (s) => typeLabel(s.type) },
            { label: "App", value: (s) => s.app ?? "" },
            ...(multi ? [{ label: "Stack", value: (s: Entity) => stackName(s.instance) }] : []),
            { label: "Owner", value: (s) => s.owner ?? "" },
            { label: "Status", value: (s) => (s.disabled ? "disabled" : "enabled") },
            { label: "Runs", value: (s) => s.usage?.runs ?? 0 },
          ]}
        />
      )}
      {searches.length > 0 && <p className="small"><Link to={searchPath({ command: name })}>Open these in Browse</Link> to filter them further.</p>}
      {name === "rest" && <RestEndpoints />}
    </div>
  );
}

/** The REST endpoints searches call with | rest, and those called over splunkd's API. */
function RestEndpoints() {
  const { catalog } = useCatalog();
  const rows = catalog.ofType("restEndpoint").map((e) => {
    const p = (e.properties ?? {}) as { exposes?: string; sensitivity?: string };
    const readers = catalog.countOfType(e.id, false, "reads");
    const u = (e.usage ?? {}) as { apiCalls?: number; adhocSearches?: number };
    return { e, exposes: p.exposes ?? "", sensitivity: p.sensitivity ?? "", readers, api: u.apiCalls ?? 0, adhoc: u.adhocSearches ?? 0 };
  }).sort((a, b) => (b.sensitivity === "critical" ? 1 : 0) - (a.sensitivity === "critical" ? 1 : 0) || b.readers - a.readers || b.api - a.api || inOrder(a.e.name, b.e.name));
  const multi = catalog.bundle.instances.length > 1;
  return (
    <section aria-labelledby="rest-eps">
      <h2 id="rest-eps">Endpoints <span className="muted small">({rows.length.toLocaleString()})</span></h2>
      <p className="muted small">
        Each endpoint by its collection (owner, app and object names left out): the searches that read it with <code>| rest</code>,
        the ad-hoc searches that did, and calls to splunkd&apos;s REST API (when the build read them; counts only, never who called).
      </p>
      {rows.length === 0 ? <p className="muted">No endpoint in the catalog.</p> : (
        <DataTable
          rows={rows}
          rowKey={(r) => r.e.id}
          csvName="delvecat-rest-endpoints.csv"
          columns={[
            { label: "Endpoint", value: (r) => r.e.name, render: (r) => <Link to={entityPath(r.e.id)}><code>{r.e.name}</code></Link> },
            ...(multi ? [{ label: "Stack", value: (r: (typeof rows)[number]) => catalog.bundle.instances.find((i) => i.id === r.e.instance)?.name ?? r.e.instance }] : []),
            { label: "Exposes", value: (r) => r.exposes, render: (r) => r.exposes
              ? <span className={r.sensitivity === "critical" ? "status-critical" : undefined}>{r.exposes}</span>
              : <span className="muted">—</span> },
            { label: "Searches reading it", value: (r) => r.readers },
            { label: "Ad-hoc runs", value: (r) => r.adhoc },
            { label: "API calls", value: (r) => r.api },
          ]}
        />
      )}
    </section>
  );
}
