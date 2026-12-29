import { useMemo } from "react";
import { Link, useParams } from "react-router-dom";
import type { Entity, EntityType } from "../generated/catalog";
import { EntityRow } from "../components/EntityBits";
import { RollupTiles } from "../components/Rollup";
import { useRiskMap } from "../lib/risk";
import { useCatalog } from "../lib/CatalogContext";
import { boundary, dataProducts, productAssets, rollup } from "../lib/domains";
import { pluralTypeLabel, typeLabel } from "../lib/labels";
import { domainPath, entityPath, searchPath } from "../lib/routes";
import { safeHref } from "../lib/safeHref";
import { useFlow } from "../lib/useFlow";
import { ShowbackTotals } from "../components/Showback";
import { FollowButton } from "../components/FollowButton";
import { productFollowId } from "../lib/follow";

/** Assets listed per type before "See all". */
const ASSET_LIMIT = 100;

function Boundary({ title, items, empty }: { title: string; items: Entity[] | undefined; empty: string }) {
  return (
    <div className="rel-group">
      <h3>{title} {items && <span className="muted">({items.length.toLocaleString()})</span>}</h3>
      {!items ? <p className="muted small" role="status">Working it out…</p> : items.length === 0 ? <p className="muted small">{empty}</p> : (
        <ul className="plain-list">
          {items.map((e) => (
            <li key={e.id}>
              <span className="muted rel-type">{typeLabel(e.type)}</span> <Link to={`${entityPath(e.id)}?tab=lineage`}>{e.displayName ?? e.name}</Link>
              {e.annotations?.domain && <span className="muted small"> · {e.annotations.domain}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function DataProductPage() {
  const { name = "" } = useParams();
  const { catalog } = useCatalog();
  const product = dataProducts(catalog).find((p) => p.name === name);
  const risk = useRiskMap(catalog); // in the background: counted without it until it is ready
  // The lineage index is built after the page has drawn (it can take a while on large catalogs).
  const flow = useFlow(catalog);
  const assets = useMemo(() => (product ? productAssets(catalog, product) : []), [catalog, product]);
  const byType = useMemo(() => {
    const m = new Map<string, Entity[]>();
    for (const a of assets) {
      const list = m.get(a.type);
      if (list) list.push(a);
      else m.set(a.type, [a]);
    }
    return [...m.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  }, [assets]);
  const edges = useMemo(() => (product && flow ? boundary(catalog, product, flow) : undefined), [catalog, product, flow]);
  const r = useMemo(() => rollup(assets, risk), [assets, risk]);
  const productNames = useMemo(() => new Set([name]), [name]);
  if (!product) {
    return <div className="stack"><h1>Not found</h1><p>No data product named <code>{name}</code> is in this bundle.</p></div>;
  }
  return (
    <div className="stack">
      <div>
        <span className="badge">Data product</span>
        <h1>{product.name}</h1>
        <p className="small"><FollowButton id={productFollowId(product.name)} what="data product" /> <span className="muted">Home shows what changed in its indexes and sourcetypes since you last looked.</span></p>
        {product.domain && <p className="small">Domain: <Link to={domainPath(product.domain)}>{product.domain}</Link></p>}
        {product.description && <p className="lede">{product.description}</p>}
        {product.owners?.length ? <p className="small">Owners: {product.owners.join(", ")}</p> : null}
        {product.links?.length ? (
          <ul className="plain-list small">{product.links.map((l) => <li key={l.url}><a href={safeHref(l.url)} target="_blank" rel="noreferrer">{l.title ?? l.url}</a></li>)}</ul>
        ) : null}
      </div>
      <RollupTiles r={r} browse={searchPath({ dataProduct: product.name })} riskPending={!risk} />
      <ShowbackTotals catalog={catalog} by="product" names={productNames} />
      <section aria-labelledby="product-boundary-h">
        <h2 id="product-boundary-h">Outside the product</h2>
        <div className="rel-grid">
        <Boundary title="Depends on (outside the product)" items={edges?.inputs} empty="Nothing outside the product feeds it." />
        <Boundary title="Used by (outside the product)" items={edges?.consumers} empty="Nothing outside the product uses it." />
        </div>
      </section>
      {byType.map(([t, ofType]) => (
        <section key={t}>
          <h2>{pluralTypeLabel(t as EntityType)} <span className="muted">({ofType.length.toLocaleString()})</span></h2>
          <ul className="entity-list">{ofType.slice(0, ASSET_LIMIT).map((e) => <EntityRow key={e.id} entity={e} inProduct={product.name} />)}</ul>
          {ofType.length > ASSET_LIMIT && (
            <p className="small"><Link to={searchPath({ dataProduct: product.name, type: t })}>See all {ofType.length.toLocaleString()}</Link></p>
          )}
        </section>
      ))}
      {product.source && <p className="muted small">Defined in <code>{product.source}</code></p>}
    </div>
  );
}
