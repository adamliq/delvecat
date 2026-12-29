import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity, EntityType } from "../generated/catalog";
import { LazyDetails } from "../components/LazyDetails";
import { useCatalog } from "../lib/CatalogContext";
import { measuredAt } from "../lib/health";
import { plural, pluralTypeLabel, typeLabel } from "../lib/labels";
import { relative } from "../lib/propertyFormat";
import { propertyStats } from "../lib/propertyStats";
import { entityPath, searchPath } from "../lib/routes";
import { formatValue, label, propertyDefs, type PropertyDef } from "../lib/structured";

/** Objects listed under a value before "and N more". */
const HOLDERS_SHOWN = 100;

function allowed(d: PropertyDef): { value: string; description?: string }[] {
  return ((d.allowedValues ?? []) as unknown[]).map((a) =>
    a && typeof a === "object" && "value" in a
      ? { value: String((a as { value: unknown }).value), description: (a as { description?: string }).description }
      : { value: String(a) });
}

function Holders({ list }: { list: Entity[] }) {
  return (
    <ul className="plain-list small">
      {list.slice(0, HOLDERS_SHOWN).map((e) => <li key={e.id}><span className="muted rel-type">{typeLabel(e.type)}</span> <Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link></li>)}
      {list.length > HOLDERS_SHOWN && <li className="muted">and {(list.length - HOLDERS_SHOWN).toLocaleString()} more</li>}
    </ul>
  );
}

export function PropertiesPage() {
  const { catalog } = useCatalog();
  const defs = propertyDefs(catalog.bundle);
  const { stats, latest } = useMemo(() => {
    const bundle = catalog.bundle;
    // Each stack's own measuring time: whether a date is overdue is judged by it.
    const nowOf = new Map(bundle.instances.map((i) => [i.id, measuredAt(bundle, i.id)]));
    const now = (e: { instance: string }) => nowOf.get(e.instance) ?? measuredAt(bundle, e.instance);
    // A value's age text (values are of objects of any stack): from the latest measuring time.
    const latest = Math.max(...nowOf.values(), measuredAt(bundle));
    return { stats: propertyStats(bundle.entities, propertyDefs(bundle), now), latest };
  }, [catalog]);
  return (
    <div className="stack">
      <div>
        <h1>Structured properties</h1>
        <p className="lede">Typed fields your team defines in annotation files, such as retention tier or compliance scope, and how much of the catalog has them filled in.</p>
      </div>
      {defs.length === 0 && (
        <p className="muted">No structured properties are defined. Add a <code>structuredProperties</code> list to an annotation file to define some.</p>
      )}
      {defs.map((d) => {
        const c = stats.get(d.id)!;
        const pct = c.applicable ? Math.round((100 * c.filled) / c.applicable) : 0;
        const values = allowed(d);
        for (const k of c.counts.keys()) if (!values.some((a) => a.value === k)) values.push({ value: k });
        return (
          <section key={d.id} id={d.id}>
            <h2>{label(d)} <span className="muted small"><code>{d.id}</code></span></h2>
            {d.description && <p>{d.description}</p>}
            <dl className="facts">
              <dt>Type</dt>
              <dd>{d.type}{d.cardinality === "multiple" ? ", several values allowed" : ""}</dd>
              <dt>Applies to</dt>
              <dd>{d.appliesTo?.length ? d.appliesTo.map((t) => pluralTypeLabel(t as EntityType)).join(", ") : "all objects"}</dd>
              <dt>Filled in</dt>
              <dd>
                {c.filled.toLocaleString()} of {c.applicable.toLocaleString()} ({c.filled > 0 && pct === 0 ? "<1" : pct}%)
                {d.required && <span className="muted"> · required</span>}
              </dd>
              {d.type === "date" && c.overdue > 0 && (
                <>
                  <dt>Overdue</dt>
                  <dd><span className="status-label status-warning">! {plural(c.overdue, "object")} last set more than a year ago</span></dd>
                </>
              )}
              {c.missing > 0 && (
                <>
                  <dt>Missing</dt>
                  <dd>
                    <Link to={searchPath({ missing: d.id })}>
                      <span className="status-label status-warning">! {plural(c.missing, "object")} missing this required value</span>
                    </Link>
                  </dd>
                </>
              )}
            </dl>
            {values.length > 0 && (
              <div className="table-wrap">
                <table className="mini-table properties-values"><caption className="visually-hidden">{`Values of ${label(d)}`}</caption>
                  <colgroup><col className="pv-value" /><col /><col className="pv-count" /></colgroup>
                  <thead><tr><th>Value</th><th>{d.type === "date" ? "Age" : "Meaning"}</th><th>Objects</th></tr></thead>
                  <tbody>
                    {(d.type === "date" ? [...values].sort((a, b) => a.value.localeCompare(b.value)) : values).map((a) => {
                      const n = c.counts.get(a.value) ?? 0;
                      const holders = c.holders.get(a.value);
                      return (
                        <tr key={a.value}>
                          <td>{d.type === "date" ? formatValue(d, a.value) : <code>{a.value}</code>}</td>
                          <td>{d.type === "date" ? (
                            // Overdue as judged by the stacks of the objects holding it (as the count above).
                            c.overdueValues.has(a.value)
                              ? <span className="status-label status-warning" title="Older than a year: review it again">! {relative(a.value, latest)}, overdue</span>
                              : <span className="muted">{relative(a.value, latest)}</span>
                          ) : a.description ?? <span className="muted">—</span>}</td>
                          <td>
                            {n > 0 && d.showInFilters ? <Link to={searchPath({ [`p.${d.id}`]: a.value })}>{n.toLocaleString()}</Link>
                              : holders?.length ? (
                                <LazyDetails className="holders" summary={n.toLocaleString()}>{() => <Holders list={holders} />}</LazyDetails>
                              ) : n.toLocaleString()}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        );
      })}
    </div>
  );
}
