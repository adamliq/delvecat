import { useMemo } from "react";
import { Link, useParams } from "react-router-dom";
import { EntityRow } from "../components/EntityBits";
import { RollupTiles } from "../components/Rollup";
import { useRiskMap } from "../lib/risk";
import { useCatalog } from "../lib/CatalogContext";
import type { Catalog } from "../lib/catalog";
import { dataProducts, domainIndex, domains, productAssets, rollup, type DataProduct, type Domain, type Rollup } from "../lib/domains";
import { plural } from "../lib/labels";
import { Meter } from "../components/Meter";
import { domainPath, productPath, searchPath } from "../lib/routes";
import { safeHref } from "../lib/safeHref";
import { ShowbackTotals } from "../components/Showback";
import { FollowButton } from "../components/FollowButton";
import { domainFollowId } from "../lib/follow";
import "./DomainsPage.css";

const ASSET_LIMIT = 100;
const names = new Intl.Collator();

/** Documentation and health of a set of assets, in one line. */
function RollupLine({ r }: { r: Rollup }) {
  if (!r.total) return null;
  const pct = (n: number) => Math.round((100 * n) / r.total);
  const issues = [
    r.critical ? `${r.critical.toLocaleString()} critical` : "",
    r.warning ? `${r.warning.toLocaleString()} with warnings` : "",
    r.atRisk ? `${r.atRisk.toLocaleString()} at risk` : "",
    r.unused ? `${r.unused.toLocaleString()} unused` : "",
    r.sensitive ? `${r.sensitive.toLocaleString()} sensitive` : "",
  ].filter(Boolean);
  return (
    <div className="rollup-line small">
      <span className="rollup-meter">Described <Meter value={r.total - r.undocumented} max={r.total} label={`${pct(r.total - r.undocumented)}%`} name="Described" /></span>
      <span className="rollup-meter">Owned <Meter value={r.owned} max={r.total} label={`${pct(r.owned)}%`} name="Owned" /></span>
      {issues.length > 0 && <span className={r.critical ? "status-label status-critical" : r.warning || r.atRisk ? "status-label status-warning" : "muted"}>{issues.join(" · ")}</span>}
    </div>
  );
}

/** Each domain's roll-up (with its sub-domains) and how many data products it has: one pass
 * over the objects for the catalog (domainIndex), and the risk counted once it is ready. */
function useDomainSummaries(catalog: Catalog, risk: Map<string, unknown> | undefined) {
  return useMemo(() => {
    const idx = domainIndex(catalog);
    const all = domains(catalog);
    const out = new Map<string, { r: Rollup; products: number }>();
    for (const d of all) {
      const tree = idx.subtree(d.name);
      out.set(d.name, {
        r: rollup(idx.assets(d.name), risk),
        products: dataProducts(catalog).filter((p) => tree.has(p.domain ?? "")).length,
      });
    }
    return out;
  }, [catalog, risk]);
}

/** Each data product's assets (the objects of its asset list that are in the catalog) and roll-up. */
function useProductSummaries(catalog: Catalog, risk: Map<string, unknown> | undefined) {
  return useMemo(() => new Map(dataProducts(catalog).map((p) => {
    const assets = productAssets(catalog, p);
    return [p.name, { count: assets.length, r: rollup(assets, risk) }] as const;
  })), [catalog, risk]);
}

function DomainTree({ items, summaries, parent, depth = 0 }: {
  items: Domain[]; summaries: Map<string, { r: Rollup; products: number }>; parent?: string; depth?: number;
}) {
  const level = items.filter((d) => (d.parent ?? undefined) === parent || (!parent && d.parent && !items.some((x) => x.name === d.parent)));
  if (!level.length || depth > 10) return null;
  return (
    <ul className={depth ? "domain-tree nested" : "domain-tree"}>
      {level.sort((a, b) => names.compare(a.name, b.name)).map((d) => {
        const { r, products } = summaries.get(d.name) ?? { r: rollup([]), products: 0 };
        return (
          <li key={d.name}>
            <div className="domain-card">
              <Link to={domainPath(d.name)} className="card-title">{d.name}</Link>
              {d.description && <div className="small">{d.description}</div>}
              <div className="muted small">
                {plural(r.total, "asset")} · {plural(products, "data product")}
                {d.owners?.length ? <> · owned by {d.owners.join(", ")}</> : null}
              </div>
              <RollupLine r={r} />
            </div>
            <DomainTree items={items} summaries={summaries} parent={d.name} depth={depth + 1} />
          </li>
        );
      })}
    </ul>
  );
}

function ProductCard({ p, summary, domain }: { p: DataProduct; summary?: { count: number; r: Rollup }; domain?: string }) {
  return (
    <div className="card">
      <Link to={productPath(p.name)} className="card-title">{p.name}</Link>
      <div className="muted small">
        {domain === undefined ? `${p.domain ?? "No domain"} · ` : ""}
        {plural(summary?.count ?? 0, "asset")}
        {domain === undefined ? (p.owners?.length ? ` · ${p.owners.join(", ")}` : "") : p.domain !== domain ? ` · ${p.domain}` : ""}
      </div>
      {p.description && <p className="small">{p.description}</p>}
      {summary && <RollupLine r={summary.r} />}
    </div>
  );
}

export function DomainsPage() {
  const { name } = useParams();
  const { catalog } = useCatalog();
  const risk = useRiskMap(catalog); // worked out in the background: counts without it until then
  const all = domains(catalog);
  const idx = domainIndex(catalog);
  const summaries = useDomainSummaries(catalog, risk);
  const productSummaries = useProductSummaries(catalog, risk);
  const products = dataProducts(catalog);

  if (!name) {
    return (
      <div className="stack">
        <div>
          <h1>Domains</h1>
          <p className="lede">Business areas that own Splunk data and content, and the data products they deliver.</p>
        </div>
        {all.length === 0 ? (
          <p className="muted">No domains are defined. Add <code>domains:</code> to a file in <code>annotations/</code> and assign objects with <code>domain:</code>.</p>
        ) : (
          <>
            <DomainTree items={all} summaries={summaries} />
            <p className="muted small">{plural(idx.unassigned, "object has", "objects have")} no domain (configured objects and those only seen in the data). <Link to={searchPath({})}>Browse</Link> and filter by Domain to review them.</p>
            <p className="small"><Link to="/datasize?group=domain">License and disk by domain</Link> · <Link to="/datasize?group=owner">by owner team</Link> · <Link to="/datasize?group=product">by data product</Link></p>
          </>
        )}
        {products.length > 0 && (
          <section>
            <h2>Data products</h2>
            <div className="cards">
              {products.map((p) => <ProductCard key={p.name} p={p} summary={productSummaries.get(p.name)} />)}
            </div>
          </section>
        )}
      </div>
    );
  }

  const domain = all.find((d) => d.name === name);
  const children = all.filter((d) => d.parent === name);
  const tree = idx.subtree(name);
  const assets = idx.assets(name);
  const own = idx.own.get(name) ?? [];
  const inDomain = products.filter((p) => tree.has(p.domain ?? ""));
  // A mistyped or old link: neither defined nor used, so not "used on objects".
  if (!domain && !assets.length && !children.length && !inDomain.length) {
    return (
      <div className="stack">
        <h1>Not found</h1>
        <p>No domain named <code>{name}</code> is defined or used in this bundle.</p>
        <p><Link to={domainPath()}>← All domains</Link></p>
      </div>
    );
  }
  return (
    <div className="stack">
      <div>
        <span className="badge">Domain</span>
        <h1>{name}</h1>
        <p className="small"><FollowButton id={domainFollowId(name)} what="domain" /> <span className="muted">Home shows what changed in its indexes and sourcetypes since you last looked.</span></p>
        {domain?.parent && <p className="small">Part of <Link to={domainPath(domain.parent)}>{domain.parent}</Link></p>}
        {domain?.description ? <p className="lede">{domain.description}</p> : !domain && <p className="muted">This domain is used on objects but not defined in the annotations.</p>}
        {domain?.owners?.length ? <p className="small">Owners: {domain.owners.join(", ")}</p> : null}
        {domain?.links?.length ? <p className="small">{domain.links.map((l) => <a key={l.url} href={safeHref(l.url)} target="_blank" rel="noreferrer">{l.title ?? l.url} </a>)}</p> : null}
      </div>
      <RollupTiles r={summaries.get(name)?.r ?? rollup(assets, risk)} browse={searchPath({ domain: [...tree] })} riskPending={!risk} />
      <ShowbackTotals catalog={catalog} by="domain" names={tree} />
      {children.length > 0 && (
        <section>
          <h2>Sub-domains</h2>
          <ul className="plain-list">{children.map((c) => <li key={c.name}><Link to={domainPath(c.name)}>{c.name}</Link> <span className="muted small">{plural(idx.assets(c.name).length, "asset")}</span></li>)}</ul>
        </section>
      )}
      {inDomain.length > 0 && (
        <section>
          <h2>Data products</h2>
          <div className="cards">
            {inDomain.map((p) => <ProductCard key={p.name} p={p} summary={productSummaries.get(p.name)} domain={name} />)}
          </div>
        </section>
      )}
      <section>
        <h2>Assets in this domain <span className="muted">({own.length.toLocaleString()}{assets.length > own.length ? `, ${assets.length.toLocaleString()} with sub-domains` : ""})</span></h2>
        <ul className="entity-list">{own.slice(0, ASSET_LIMIT).map((e) => <EntityRow key={e.id} entity={e} inDomain />)}</ul>
        {own.length > ASSET_LIMIT && <p className="small"><Link to={searchPath({ domain: name })}>See all {own.length.toLocaleString()}</Link></p>}
      </section>
    </div>
  );
}
