import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { isDetection } from "../lib/coverage";
import { typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";

const RUNNERS = new Set(["esAutomationRule", "responseTemplate", "soarPlaybook"]);
const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;

/** The detections behind an analytic story, a risk factor or a SOAR playbook: the other
 * direction of the links their detections' pages show. */
export function detectionsFor(catalog: Catalog, e: Entity): { title: string; note: string; items: Entity[] } | undefined {
  const same = (x: Entity) => x.instance === e.instance;
  if (e.type === "analyticStory") {
    const items = catalog.entities.filter((x) => same(x) && isDetection(x) && Array.isArray(props(x).analyticStories) && (props(x).analyticStories as string[]).includes(e.name));
    return { title: "Detections in this story", note: "Detections that name this story.", items };
  }
  if (e.type === "riskFactor") {
    const type = props(e).riskObjectType as string | undefined;
    const items = catalog.entities.filter((x) => same(x) && isDetection(x) && !x.disabled &&
      ((props(x).riskObjects ?? []) as { type?: string }[]).some((o) => !type || o.type === type));
    return { title: "Detections whose risk it adjusts", note: type ? `Enabled detections whose risk events have a ${type} risk object: this factor's conditions apply to their risk scores.` : "Enabled detections that make risk events.", items };
  }
  if (e.type === "soarPlaybook") {
    // A playbook runs on containers with its labels: the detections that send findings with
    // one of them, plus what runs it by name (automation rules, response plans, playbooks).
    const labels = new Set((props(e).labels ?? []) as string[]);
    const items = new Map<string, Entity>();
    for (const l of catalog.ofType("soarLabel")) {
      if (!labels.has(l.name)) continue;
      for (const x of catalog.edgesTo(l.id)) {
        const d = catalog.byId.get(x.from);
        if (d && isDetection(d)) items.set(d.id, d);
      }
    }
    // Only what names it directly: a wider walk upstream reaches every risk rule through the
    // risk index and the incident rule over it.
    for (const x of catalog.edgesTo(e.id)) {
      const r = catalog.byId.get(x.from);
      if (!r) continue;
      if (x.type === "triggers" && isDetection(r)) items.set(r.id, r);
      else if (x.type === "uses" && RUNNERS.has(r.type)) items.set(r.id, r);
    }
    return { title: "Triggered by", note: `Detections whose findings carry its label${labels.size === 1 ? "" : "s"} (${[...labels].join(", ") || "none"}), and the automation rules, response plans and playbooks that run it.`, items: [...items.values()] };
  }
  return undefined;
}

export function SecurityLinksPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const d = detectionsFor(catalog, entity);
  if (!d) return null;
  const items = [...d.items].sort((a, b) => (a.displayName ?? a.name).localeCompare(b.displayName ?? b.name));
  return (
    <section>
      <h2>{d.title}</h2>
      <p className="muted small">{d.note}</p>
      {items.length ? (
        <ul className="plain-list">
          {items.map((x) => <li key={x.id}>{!isDetection(x) && <span className="muted rel-type">{typeLabel(x.type)} </span>}<Link to={entityPath(x.id)}>{x.displayName ?? x.name}</Link>{x.disabled && <span className="muted small"> (disabled)</span>}</li>)}
        </ul>
      ) : <p className="muted small">None found in the catalog.</p>}
    </section>
  );
}
