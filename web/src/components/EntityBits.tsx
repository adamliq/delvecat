import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { effectiveDescription, owners } from "../lib/annotate";
import { useCatalog, usePropertyDefs, useRisk } from "../lib/CatalogContext";
import { propLabel } from "../lib/propertyFormat";
import { highlightParts, matchSnippet, type Match } from "../lib/search";
import { PRODUCT_LABELS, typeLabel } from "../lib/labels";
import { summaryChips } from "../lib/structured";
import { StatusLabel } from "./StatusLabel";
import { domainPath, entityPath, glossaryPath, productPath, searchPath } from "../lib/routes";
import { playbookState, productOf } from "../lib/soar";

export function TypeBadge({ entity }: { entity: Pick<Entity, "type"> }) {
  return <span className={`badge badge-${entity.type}`}>{typeLabel(entity.type)}</span>;
}

/** Owners, tags, classifications and glossary terms as linked chips. */
/** Short kind names before compact chips, so a domain, a product and a tag read apart. */
const COMPACT_KIND: Record<string, string> = { domain: "Domain", product: "Data product", classification: "Classification", term: "Term" };

export function AnnotationChips({ entity, compact = false, hideDomain = false, hideProduct }: { entity: Entity; compact?: boolean; hideDomain?: boolean; hideProduct?: string }) {
  const a = entity.annotations;
  if (!a) return null;
  const groups: [string, string, string[] | undefined, (v: string) => string][] = [
    ["domain", "Domain", a.domain ? [a.domain] : undefined, (v) => domainPath(v)],
    ["product", "Data product", a.dataProducts, (v) => productPath(v)],
    ["owner", "Owner (team)", a.owners, (v) => searchPath({ owner: v })],
    ["classification", "Classification", a.classifications, (v) => searchPath({ classification: v })],
    ["tag", "Tag", a.tags, (v) => searchPath({ tag: v })],
    ["term", "Term", a.glossaryTerms, (v) => glossaryPath(v)],
  ];
  // Compact chips sit under a line that already names the owners.
  const items = groups.filter(([kind]) => !(compact && kind === "owner") && !(hideDomain && kind === "domain")).flatMap(([kind, label, values, to]) =>
    (values ?? []).filter((v) => !(kind === "product" && v === hideProduct)).map((v) => (
      <Link key={`${kind}:${v}`} to={to(v)} className={`chip chip-${kind}`} title={`${label}: ${v}`}>
        {(!compact || COMPACT_KIND[kind]) && <span className="chip-kind">{compact ? COMPACT_KIND[kind] : label}</span>}
        {v}
      </Link>
    )),
  );
  return items.length ? <span className="chips">{items}</span> : null;
}

/** Text with the matched words marked. */
export function Highlight({ text, terms }: { text: string; terms?: string[] }) {
  if (!terms?.length) return <>{text}</>;
  return <>{highlightParts(text, terms).map(([t, hit], i) => (hit ? <mark key={i}>{t}</mark> : <span key={i}>{t}</span>))}</>;
}

/** `inDomain` / `inProduct`: listed on that domain's or product's page, so its chip would only repeat the page. */
export function EntityRow({ entity, match, inDomain, inProduct, alsoIn = [] }: {
  entity: Entity; match?: Match; inDomain?: boolean; inProduct?: string;
  /** The same object in other stacks, listed on this one row ("also in …"). */
  alsoIn?: Entity[];
}) {
  const description = effectiveDescription(entity);
  const summary = summaryChips(usePropertyDefs(), entity);
  const risk = useRisk(entity.id);
  const { catalog } = useCatalog();
  const instances = catalog.bundle.instances;
  const instance = instances.length > 1 ? instances.find((i) => i.id === entity.instance)?.name ?? entity.instance : undefined;
  const snippet = matchSnippet(entity, match);
  // Its own health problems, as on its page: the worst status, the first problem in words.
  const problems = (entity.health?.checks ?? []).filter((c) => c.status !== "ok");
  const status = entity.health && entity.health.status !== "ok" ? entity.health.status : undefined;
  return (
    <li className="entity-row">
      <div className="entity-row-head">
        <TypeBadge entity={entity} />
        <Link to={entityPath(entity.id)} state={{ from: `${window.location.hash.replace(/^#/, "") || "/"}` }} className={`entity-name${entity.type === "adhocSearch" ? " spl-title" : ""}`}>
          <Highlight text={entity.displayName ?? entity.name} terms={match?.terms} />
        </Link>
        {entity.type === "soarPlaybook"
          ? playbookState(entity) === "Inactive" && <span className="muted-tag">inactive</span>
          : entity.disabled && <span className="muted-tag">disabled</span>}
        {status && <span className="health-pill" title={problems.map((c) => c.message).join("\n")}><StatusLabel status={status} /></span>}
        {risk && (
          <span className={`status-label risk-pill status-${risk.severity}`} title={`Depends on: ${risk.causes.map((c) => c.root.name).join(", ")}`}>
            At risk
          </span>
        )}
      </div>
      <div className="entity-row-meta">
        {PRODUCT_LABELS[productOf(entity)]}
        {instance && <> · {instance}</>}
        {alsoIn.length > 0 && <> · also in {alsoIn.map((o, i) => <span key={o.id}>{i > 0 && ", "}<Link to={entityPath(o.id)}>{instances.find((x) => x.id === o.instance)?.name ?? o.instance}</Link></span>)}</>}
        {entity.app && <> · app <span className="entity-app">{entity.app}</span></>}
        {owners(entity).length > 0 && <> · owned by {owners(entity).join(", ")}</>}
        {entity.sharing === "user" && <> · private to {entity.owner}</>}
      </div>
      {description && <p className="entity-row-desc"><Highlight text={description} terms={match?.terms} /></p>}
      {status && problems[0] && (
        <p className={`entity-row-problem small problem-${status}`}>
          {problems[0].message}
          {problems.length > 1 && <span className="muted"> · {problems.length - 1} more</span>}
        </p>
      )}
      {snippet?.text && (
        <p className="match-snippet small">
          <span className="muted">Matched {snippet.key ? <>{propLabel(snippet.key)}</> : snippet.where}: </span>
          <code><Highlight text={snippet.text} terms={match?.terms} /></code>
        </p>
      )}
      <AnnotationChips entity={entity} compact hideDomain={inDomain} hideProduct={inProduct} />
      {summary.length > 0 && (
        <span className="chips">
          {summary.map((c) => <span key={c.id} className="chip chip-property">{c.text}</span>)}
        </span>
      )}
    </li>
  );
}
