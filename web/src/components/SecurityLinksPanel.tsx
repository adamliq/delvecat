import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { detectionsOf, isDetection } from "../lib/coverage";
import { playbookStarters } from "../lib/soar";
import { StackTag } from "./StackTag";
import { StoryDetections } from "./StoryDetections";
import { typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;

/** The detections behind an analytic story, a risk factor or a SOAR playbook: the other
 * direction of the links their detections' pages show. */
export function detectionsFor(catalog: Catalog, e: Entity): { title: string; note: string; items: Entity[]; sorted?: boolean } | undefined {
  const same = (x: Entity) => x.instance === e.instance;
  if (e.type === "analyticStory") {
    const items = detectionsOf(catalog).filter((x) => same(x) && Array.isArray(props(x).analyticStories) && (props(x).analyticStories as string[]).includes(e.name));
    return { title: "Detections in this story", note: "Detections that name this story.", items };
  }
  if (e.type === "riskFactor") {
    const type = props(e).riskObjectType as string | undefined;
    const items = detectionsOf(catalog).filter((x) => same(x) && !x.disabled &&
      ((props(x).riskObjects ?? []) as { type?: string }[]).some((o) => !type || o.type === type));
    return { title: "Detections whose risk it adjusts", note: type ? `Enabled detections whose risk events have a ${type} risk object: this factor's conditions apply to their risk scores.` : "Enabled detections that make risk events.", items };
  }
  if (e.type === "soarPlaybook") {
    const p = playbookStarters(catalog, e);
    const more = p.total - p.items.length;
    return { title: p.title, note: p.note + (more > 0 ? ` The first ${p.items.length.toLocaleString()} of ${p.total.toLocaleString()}.` : ""), items: p.items, sorted: true };
  }
  return undefined;
}

export function SecurityLinksPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  // A story's detections with whether each can fire, and what stops the others.
  if (entity.type === "analyticStory") return <StoryDetections catalog={catalog} story={entity} />;
  const d = detectionsFor(catalog, entity);
  if (!d) return null;
  const items = d.sorted ? d.items : [...d.items].sort((a, b) => (a.displayName ?? a.name).localeCompare(b.displayName ?? b.name));
  return (
    <section>
      <h2>{d.title}</h2>
      <p className="muted small">{d.note}</p>
      {items.length ? (
        <ul className="plain-list">
          {items.map((x) => <li key={x.id}>{!isDetection(x) && <span className="muted rel-type">{typeLabel(x.type)} </span>}<Link to={entityPath(x.id)}>{x.displayName ?? x.name}</Link><StackTag instance={x.instance} />{x.disabled && <span className="muted small"> (disabled)</span>}</li>)}
        </ul>
      ) : <p className="muted small">None found in the catalog.</p>}
    </section>
  );
}
