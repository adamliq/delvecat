import { memo } from "react";
import { Link, useParams } from "react-router-dom";
import { flag, useUrlState } from "../lib/urlState";
import { plural } from "../lib/labels";
import type { GlossaryTerm } from "../generated/catalog";
import { EntityRow } from "../components/EntityBits";
import { parseSource } from "../lib/annotate";
import { useCatalog } from "../lib/CatalogContext";
import type { Catalog } from "../lib/catalog";
import { fieldName } from "../lib/fieldLineage";
import { compareOwners, glossaryRows, sourcetypeNamed, termFields, termUsage } from "../lib/glossaryFields";
import { effectiveClassifications } from "../lib/governance";
import { entityPath, glossaryPath, searchPath } from "../lib/routes";
import { fieldType, nullRate } from "../lib/schema";
import { safeHref } from "../lib/safeHref";

/** Objects listed on a term's page before "See all". */
const OBJECT_LIMIT = 100;
const collator = new Intl.Collator();

/** Resolve a term or one of its synonyms (case-insensitive). */
function findTerm(glossary: GlossaryTerm[], name: string): GlossaryTerm | undefined {
  const n = name.toLowerCase();
  return glossary.find((t) => t.term.toLowerCase() === n || t.synonyms?.some((s) => s.toLowerCase() === n));
}

export function GlossaryPage() {
  const { term } = useParams();
  const { catalog } = useCatalog();
  const glossary = catalog.bundle.glossary ?? [];
  const used = termUsage(catalog); // worked out once per catalog, as each term's fields are
  const [params, update] = useUrlState();
  const q = params.get("q") ?? "";
  const sort = params.get("sort") ?? "name";
  const unusedOnly = flag(params, "unused");

  if (term) {
    const def = findTerm(glossary, term);
    const names = [def?.term ?? term, ...(def?.synonyms ?? [])].map((n) => n.toLowerCase());
    const entities = [...new Set(names.flatMap((n) => used.get(n) ?? []))];
    // A mistyped or old link: neither defined nor used, so not "used on objects".
    if (!def && !entities.length) {
      return (
        <div className="stack">
          <h1>Not found</h1>
          <p>No glossary term named <code>{term}</code> is defined or used in this bundle.</p>
          <p><Link to={glossaryPath()}>← All terms</Link></p>
        </div>
      );
    }
    // The term as written on the objects (the Browse filter matches it exactly), synonyms too.
    const labels = entities.length <= OBJECT_LIMIT ? [] : [...new Set(entities.flatMap((e) => (e.annotations?.glossaryTerms ?? []).filter((t) => names.includes(t.toLowerCase()))))];
    const src = catalog.bundle.annotationSource;
    const file = def?.source ? parseSource(def.source) : undefined;
    return (
      <div className="stack">
        <div>
          <span className="badge">Glossary term</span>
          <h1>{def?.term ?? term}</h1>
          {def?.description ? <p className="lede">{def.description}</p> : (
            <p className="muted">This term is used on objects but not defined in the glossary yet.</p>
          )}
          {def?.synonyms?.length ? <p className="small">Also called: {def.synonyms.join(", ")}</p> : null}
          {def?.owner ? <p className="small">Owned by {def.owner}</p> : null}
          {def?.related?.length ? (
            <p className="small">Related: {def.related.map((r, i) => (
              <span key={r}>{i > 0 && ", "}<Link to={glossaryPath(r)}>{r}</Link></span>
            ))}</p>
          ) : null}
          {src && file && (
            <p className="small">
              <a href={safeHref(`${src.repoUrl}/edit/${encodeURIComponent(src.branch)}/${file.file}`)} target="_blank" rel="noreferrer">
                Suggest an edit
              </a> <span className="muted">({def!.source})</span>
            </p>
          )}
        </div>
        {def && <TermFields catalog={catalog} def={def} />}
        <section>
          <h2>Objects using this term ({entities.length.toLocaleString()})</h2>
          {entities.length ? <ul className="entity-list">{entities.slice(0, OBJECT_LIMIT).map((e) => <EntityRow key={e.id} entity={e} />)}</ul>
            : <p className="muted">No object uses this term yet: add it on an object's Annotations tab.</p>}
          {entities.length > OBJECT_LIMIT && <p className="small"><Link to={searchPath({ term: labels })}>See all {entities.length.toLocaleString()}</Link></p>}
        </section>
        <p><Link to={glossaryPath()}>← All terms</Link></p>
      </div>
    );
  }

  const defined = new Set(glossary.flatMap((t) => [t.term, ...(t.synonyms ?? [])].map((n) => n.toLowerCase())));
  const undefinedTerms = [...used.keys()].filter((k) => !defined.has(k));
  const text = q.trim().toLowerCase();
  const rows = glossaryRows(catalog)
    .filter(({ t, objects, tf }) => (!unusedOnly || (!objects && !tf.fields.length))
      && (!text || `${t.term} ${(t.synonyms ?? []).join(" ")} ${t.description ?? ""} ${t.owner ?? ""}`.toLowerCase().includes(text)))
    .sort((a, b) => (sort === "used" ? b.objects + b.tf.fields.length - (a.objects + a.tf.fields.length) : 0)
      || (sort === "owner" ? compareOwners(a.t.owner, b.t.owner, collator) : 0)
      || collator.compare(a.t.term, b.t.term));

  return (
    <div className="stack">
      <div>
        <h1>Glossary</h1>
        <p className="lede">Business terms used to describe Splunk data, maintained in the annotations folder.</p>
      </div>
      {glossary.length === 0 && <p className="muted">No glossary terms are defined in this bundle.</p>}
      {glossary.length > 0 && (
        <div className="insights-filters">
          <input type="search" placeholder="Term, synonym or definition" aria-label="Search terms" value={q} onChange={(e) => update({ q: e.target.value })} />
          <label className="sort">Sort
            <select value={sort} onChange={(e) => update({ sort: e.target.value === "name" ? undefined : e.target.value })}>
              <option value="name">Name</option>
              <option value="used">Most used</option>
              <option value="owner">Owner</option>
            </select>
          </label>
          <label className="sort"><input type="checkbox" checked={unusedOnly} onChange={(e) => update({ unused: e.target.checked })} /> Only unused terms</label>
          <span className="muted small" role="status">{rows.length} of {glossary.length} terms</span>
        </div>
      )}
      <dl className="glossary">
        {rows.map(({ t, objects, tf }) => (
          <div key={t.term} className="glossary-item">
            <dt>
              <Link to={glossaryPath(t.term)}>{t.term}</Link>{" "}
              <span className="muted small">
                {plural(objects, "object")}{t.fields?.length ? `, ${plural(tf.fields.length, "field")}` : ""}{t.owner ? `, owned by ${t.owner}` : ""}
              </span>
              {!objects && !tf.fields.length && <> <span className="muted-tag">unused</span></>}
              {tf.inconsistent.length > 0 && <> <span className="status-label status-warning">! Inconsistent type: {tf.inconsistent.join(", ")}</span></>}
            </dt>
            <dd>
              {t.description ?? <span className="muted">No definition.</span>}
              {t.synonyms?.length ? <div className="muted small">Also called: {t.synonyms.join(", ")}</div> : null}
              {tf.sourcetypes.size > 0 && <SourcetypeLinks catalog={catalog} names={tf.sourcetypes} />}
            </dd>
          </div>
        ))}
      </dl>
      {glossary.length > 0 && !rows.length && <p className="muted">No term matches.</p>}
      {undefinedTerms.length > 0 && (
        <section>
          <h2>Used but not defined</h2>
          <ul className="plain-list">
            {undefinedTerms.map((k) => {
              const label = used.get(k)![0].annotations!.glossaryTerms!.find((t) => t.toLowerCase() === k)!;
              return <li key={k}><Link to={glossaryPath(label)}>{label}</Link></li>;
            })}
          </ul>
        </section>
      )}
    </div>
  );
}

/** A term's sourcetypes, each linked to its fields: drawn again only when the catalog changes
 * (not on each keystroke in the filter box; there can be thousands). */
const SourcetypeLinks = memo(function SourcetypeLinks({ catalog, names }: { catalog: Catalog; names: Set<string> }) {
  return (
    <div className="small">From sourcetypes:{" "}
      {[...names].sort().map((st, i) => {
        const e = sourcetypeNamed(catalog, st);
        return <span key={st}>{i > 0 && ", "}{e ? <Link to={`${entityPath(e.id)}?tab=fields`}>{st}</Link> : st}</span>;
      })}
    </div>
  );
});

function TermFields({ catalog, def }: { catalog: Catalog; def: GlossaryTerm }) {
  const { fields, inconsistent, sourcetypes } = termFields(catalog, def);
  if (!fields.length && !def.fields?.length) return null;
  return (
    <section>
      <h2>Fields ({fields.length.toLocaleString()} in {plural(sourcetypes.size, "sourcetype")})</h2>
      {def.fields?.length ? <p className="muted small">Field names that carry this term: {def.fields.map((n, i) => <span key={n}>{i > 0 && ", "}<code>{n}</code></span>)}</p> : null}
      {inconsistent.length > 0 && (
        <p><span className="status-label status-warning">! Inconsistent type</span> {inconsistent.map((n, i) => <span key={n}>{i > 0 && ", "}<code>{n}</code></span>)}{" "}
          {inconsistent.length === 1 ? "is" : "are"} a number in some sourcetypes and text in others, so searches comparing values may miss events.</p>
      )}
      {fields.length === 0 ? <p className="muted">No sampled sourcetype has these fields.</p> : (
        <div className="table-wrap">
          <table className="mini-table"><caption className="visually-hidden">Sourcetypes with these fields</caption>
            <thead><tr><th>Sourcetype</th><th>Field</th><th>Type</th><th className="num">Null rate</th><th>Sensitive</th></tr></thead>
            <tbody>
              {fields.map((f) => {
                const st = String((f.properties as { sourcetype?: string })?.sourcetype ?? "");
                const nr = nullRate(f);
                const t = fieldType(f);
                return (
                  <tr key={f.id}>
                    <td><Link to={`${entityPath(`${f.instance}:sourcetype:${st}`)}?tab=fields`}>{st}</Link></td>
                    <td><Link to={entityPath(f.id)}><code>{fieldName(f)}</code></Link></td>
                    <td>{t === "unknown" ? "config" : t}{inconsistent.includes(fieldName(f)) && <span className="status-label status-warning small"> ! differs</span>}</td>
                    <td className="num">{nr === undefined ? "—" : `${Math.round(nr * 1000) / 10}%`}</td>
                    <td>{effectiveClassifications(f).filter((c) => c.sensitive).map((c) => c.name).join(", ") || <span className="muted">—</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
