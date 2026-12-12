import { StackTag } from "./StackTag";
import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { plural, typeLabel } from "../lib/labels";
import { PagedList } from "./PagedList";
import { atRiskFrom, useRiskMap, type RiskCause } from "../lib/risk";
import { entityPath } from "../lib/routes";

const SHOWN = 5;

const name = (e: Entity) => e.displayName ?? e.name;

function Cause({ c }: { c: RiskCause }) {
  return (
    <li>
      <span className="muted rel-type">{typeLabel(c.root.type)}</span> <Link to={entityPath(c.root.id)}>{name(c.root)}</Link>
      {": "}{c.problems.map((p) => p.summary).join("; ")}
      <span className="muted small">
        {" · "}
        {c.depth === 1 ? "direct dependency" : <>{c.depth} hops away, via {typeLabel(c.via!.type).toLowerCase()} <Link to={entityPath(c.via!.id)}>{name(c.via!)}</Link></>}
        {c.partial && " · one of several sources, so only partly affected"}
      </span>
    </li>
  );
}

/** Shown on an object that depends on something with a problem. */
export function RiskBanner({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  // Worked out in the background: the banner appears once the map is ready.
  const risk = useRiskMap(catalog)?.get(entity.id);
  if (!risk) return null;
  const n = risk.causes.length;
  return (
    <section className={`risk-banner risk-${risk.severity}`} aria-label="At risk">
      {/* One line until opened: the causes can run long above the page's own content. */}
      <details>
        <summary>
          <span className={`status-label status-${risk.severity}`}>{risk.severity === "critical" ? "✕" : "!"} At risk</span>{" "}
          Depends on {n === 1 ? "an object" : `${n} objects`} with problems, so it may be missing data or failing.{" "}
          <span className="muted small">Show {n === 1 ? "it" : "them"}</span>
        </summary>
        <PagedList items={risk.causes} first={SHOWN} className="plain-list small" render={(c) => <Cause key={c.root.id} c={c} />} />
      </details>
    </section>
  );
}

/** On an object with a problem: what its problem puts at risk. */
export function BlastRadius({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const map = useRiskMap(catalog);
  const hit = useMemo(() => (map ? atRiskFrom(catalog, entity.id, map) : []), [catalog, entity.id, map]);
  if (!hit.length) return null;
  const row = ({ entity: e, cause }: (typeof hit)[number]) => (
    <li key={e.id}>
      <span className="muted rel-type">{typeLabel(e.type)}</span> <Link to={entityPath(e.id)}>{name(e)}</Link><StackTag instance={e.instance} />
      <span className="muted small">
        {" · "}{cause.depth === 1 ? "direct" : `${cause.depth} hops`}
        {cause.partial && " · partly affected"}
      </span>
    </li>
  );
  return (
    <section>
      <h2 data-nav="Puts at risk">Puts {plural(hit.length, "object")} at risk</h2>
      <p className="muted small">Objects that depend on this one and may be missing data or failing until it is fixed.</p>
      <PagedList items={hit} render={row} />
    </section>
  );
}
