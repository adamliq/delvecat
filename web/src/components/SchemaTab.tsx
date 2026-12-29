import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { effectiveDescription } from "../lib/annotate";
import { CIM_REFERENCE_VERSION } from "../lib/cimReference";
import { fieldName } from "../lib/fieldLineage";
import { termsOfField } from "../lib/glossaryFields";
import { effectiveClassifications } from "../lib/governance";
import { entityPath, glossaryPath } from "../lib/routes";
import { cimCoverage, fieldType, nullRate, schemaFields } from "../lib/schema";
import { SimilarSchemas } from "./SimilarSchemas";
import { Meter } from "./Meter";

type Filter = "all" | "number" | "string" | "cim" | "sensitive";

const FILTERS: [Filter, string][] = [["all", "All fields"], ["number", "Number"], ["string", "Text"], ["cim", "CIM"], ["sensitive", "Sensitive"]];

/** The schema of a sourcetype: typed fields with profile, tags and terms, and similar schemas. */
export function SchemaTab({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const [filter, setFilter] = useState<Filter>("all");
  // Worked out once per object, not on each click of a filter.
  const { fields, cim, rows, maxReaders, maxDistinct, counts } = useMemo(() => {
    const fields = schemaFields(catalog, entity);
    const cim = cimCoverage(catalog, entity);
    const rows = fields.map((f) => {
      const name = fieldName(f);
      return {
        f, name, type: fieldType(f),
        readers: catalog.countOfType(f.id, false, "readsField"),
        sensitive: effectiveClassifications(f).filter((c) => c.sensitive),
        cim: cim.cimFields.has(name),
        distinct: ((f.properties as { observed?: { distinctCount?: number } })?.observed ?? {}).distinctCount,
        terms: termsOfField(catalog, f),
      };
    });
    const counts: Record<Filter, number> = { all: rows.length, number: 0, string: 0, cim: 0, sensitive: 0 };
    for (const r of rows) {
      if (r.type === "number" || r.type === "string") counts[r.type]++;
      if (r.cim) counts.cim++;
      if (r.sensitive.length) counts.sensitive++;
    }
    return {
      fields, cim, rows, counts,
      maxReaders: rows.reduce((m, r) => Math.max(m, r.readers), 1),
      maxDistinct: rows.reduce((m, r) => Math.max(m, Number(r.distinct ?? 0)), 1),
    };
  }, [catalog, entity]);
  const shown = rows.filter((r) =>
    filter === "all" || (filter === "cim" ? r.cim : filter === "sensitive" ? r.sensitive.length > 0 : r.type === filter));

  return (
    <div className="stack">
      <dl className="schema-strip">
        <div><dt>Fields</dt><dd>{fields.length}</dd></div>
        <div>
          <dt>Data models</dt>
          <dd>{cim.models.length ? cim.models.map((m, i) => <span key={m.id}>{i > 0 && ", "}<Link to={entityPath(m.id)}>{m.displayName ?? m.name}</Link></span>)
            : <span className="muted">not mapped</span>}</dd>
        </div>
        <div>
          <dt>CIM coverage</dt>
          <dd>{cim.pct === undefined ? <span className="muted">n/a</span>
            : <Meter value={cim.pct} max={100} label={`${cim.pct}%`} name="Share of fields that are data model fields" />}</dd>
        </div>
        <div><dt>Sensitive fields</dt><dd>{counts.sensitive}</dd></div>
      </dl>
      {cim.fromReference && (
        <p className="muted small">Data model fields come from the built-in {CIM_REFERENCE_VERSION} reference: the data model in this catalog does not list its own.</p>
      )}

      <section>
        <div className="results-bar">
          <h2>Field schema</h2>
          <div className="view-switch" role="group" aria-label="Filter fields">
            {FILTERS.filter(([k]) => k === "all" || counts[k] > 0).map(([k, label]) => (
              <button key={k} type="button" className={`btn btn-small${filter === k ? " btn-selected" : ""}`} aria-pressed={filter === k} onClick={() => setFilter(k)}>
                {label} <span className="muted">{counts[k]}</span>
              </button>
            ))}
          </div>
        </div>
        <p className="muted small">From sampled events and props.conf. Null rate is the share of sampled events without the field.</p>
        <div className="table-wrap">
          <table className="mini-table schema-table"><caption className="visually-hidden">Fields</caption>
            <thead><tr><th>Field</th><th>Type</th><th>Null rate</th><th>Distinct values</th><th>Tags</th><th>Glossary term</th><th>Used by</th></tr></thead>
            <tbody>
              {shown.map(({ f, name, type, readers: n, sensitive, cim: inCim, distinct, terms }) => {
                const nr = nullRate(f);
                const description = effectiveDescription(f);
                return (
                  <tr key={f.id}>
                    <td>
                      <Link to={entityPath(f.id)}><code>{name}</code></Link>
                      {description && <div className="muted small">{description}</div>}
                    </td>
                    <td><span className={`type-tag type-${type}`}>{type === "unknown" ? "config" : type}</span></td>
                    <td>{nr === undefined ? <span className="muted" title="Defined in props.conf, not seen in sampled events">—</span>
                      : <Meter value={Math.round(nr * 1000) / 10} max={100} label={`${Math.round(nr * 1000) / 10}%`} name={`Null rate of ${name}`} />}</td>
                    <td>{distinct === undefined ? <span className="muted">—</span>
                      : <Meter value={distinct} max={maxDistinct} label={distinct.toLocaleString()} name={`Distinct values of ${name}`} />}</td>
                    <td>
                      <span className="chips">
                        {sensitive.map((c) => <span key={c.name} className="chip chip-classification" title={c.how}>{c.name}</span>)}
                        {inCim && <span className="chip chip-cim" title="A field of the data model this sourcetype feeds">CIM</span>}
                      </span>
                    </td>
                    <td>{terms.length ? terms.map((t, i) => <span key={t}>{i > 0 && ", "}<Link to={glossaryPath(t)}>{t}</Link></span>) : <span className="muted">—</span>}</td>
                    <td><Meter value={n} max={maxReaders} name={`Objects using ${name}`} label={n ? <Link to={entityPath(f.id)}>{n}</Link> : <span className="muted">0</span>} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <SimilarSchemas catalog={catalog} entity={entity} />
    </div>
  );
}
