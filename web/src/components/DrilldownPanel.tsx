import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { entityPath } from "../lib/routes";
import { typeLabel } from "../lib/labels";
import { SplCode } from "./SplCode";

export interface Drilldown { name?: string | null; search: string; earliestOffset?: string | null; latestOffset?: string | null; disabled?: boolean }
interface DrillProps { createsNotable?: boolean; drilldowns?: Drilldown[]; nextStepActions?: string[]; nextSteps?: string | null; investigationProfiles?: string[]; artifactFields?: Record<string, string[]> }

/** Property keys this panel shows, left out of the object's general properties. */
export const DRILLDOWN_KEYS = new Set(["drilldowns", "nextStepActions", "nextSteps", "investigationProfiles", "artifactFields"]);

const DRILL_CHECKS = new Set(["drilldownTokenNotOutput", "drilldownBroken", "drilldownNoTime", "artifactFieldNotOutput"]);

/** Next-step text with its [[action|name]] links pointing at the adaptive response actions. */
function NextSteps({ text, catalog, entity }: { text: string; catalog: Catalog; entity: Entity }) {
  const parts = text.split(/(\[\[action\|[^\]|]+\]\])/);
  return (
    <p className="next-steps" style={{ whiteSpace: "pre-wrap" }}>
      {parts.map((part, i) => {
        const m = /^\[\[action\|([^\]|]+)\]\]$/.exec(part);
        if (!m) return <span key={i}>{part}</span>;
        const name = m[1].trim();
        const o = catalog.findOne(entity.instance, "adaptiveResponseAction", name);
        return o ? <Link key={i} to={entityPath(o.id)}>{o.displayName ?? name}</Link> : <code key={i}>{name}</code>;
      })}
    </p>
  );
}

const offsetText = (v?: string | null) =>
  !v ? null : v === "$info_min_time$" ? "start of the finding's search" : v === "$info_max_time$" ? "end of the finding's search" : /^\d+$/.test(v) ? `${Number(v).toLocaleString()} s` : v;

/** What ES shows an analyst on a finding from this search: its drilldown searches (with
 * what they read), the adaptive response actions in its next steps, and its
 * investigation profiles. */
export function DrilldownPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const p = (entity.properties ?? {}) as DrillProps;
  if (!p.createsNotable && !p.drilldowns?.length) return null;
  const drilldowns = p.drilldowns ?? [];
  const actions = p.nextStepActions ?? [];
  const profiles = p.investigationProfiles ?? [];
  const artifacts = Object.entries(p.artifactFields ?? {});
  const reads = catalog.edgesFrom(entity.id).filter((x) => x.type === "drillsInto").map((x) => catalog.byId.get(x.to)).filter((x): x is Entity => !!x);
  const missing = (entity.lineage as { drilldownUnresolved?: string[] } | undefined)?.drilldownUnresolved ?? [];
  const problems = entity.health?.checks?.filter((c) => DRILL_CHECKS.has(c.check)) ?? [];

  return (
    <section className="drilldown-panel">
      <h2>Drilldown searches</h2>
      {problems.map((c) => (
        <p key={c.check} className="status-label status-warning">! {c.message}</p>
      ))}
      {drilldowns.length === 0 ? (
        <p className="muted small">None: an analyst opening a finding from this search has no prepared search for the events behind it.</p>
      ) : (
        drilldowns.map((d, i) => {
          const from = offsetText(d.earliestOffset);
          const to = offsetText(d.latestOffset);
          return (
            <div key={i} className="drilldown">
              <h3>{d.name || `Drilldown ${i + 1}`}{d.disabled && <span className="muted small"> · disabled (not offered to the analyst)</span>}</h3>
              <p className="muted small">
                {from || to ? `From ${from ?? "(not set)"} to ${to ?? "(not set)"}` : "No time offsets set"}
              </p>
              <SplCode text={d.search} catalog={catalog} entity={entity} />
            </div>
          );
        })
      )}
      {(reads.length > 0 || missing.length > 0) && (
        <>
          <h3>What the drilldowns read</h3>
          <ul className="plain-list">
            {reads.map((r) => (
              <li key={r.id}>
                <Link to={entityPath(r.id)}>{r.displayName ?? r.name}</Link>{" "}
                <span className="muted small">{typeLabel(r.type)}{r.disabled ? " · disabled" : ""}</span>
              </li>
            ))}
            {missing.map((m) => (
              <li key={m}><code>{m}</code> <span className="status-label status-warning">! not found</span></li>
            ))}
          </ul>
        </>
      )}
      {p.nextSteps && (
        <>
          <h3>Next steps</h3>
          <NextSteps text={p.nextSteps} catalog={catalog} entity={entity} />
        </>
      )}
      <dl className="facts">
        <dt>Next-step actions</dt>
        <dd>
          {actions.length ? actions.map((a, i) => {
            const o = catalog.findOne(entity.instance, "adaptiveResponseAction", a);
            return <span key={a}>{i > 0 && ", "}{o ? <Link to={entityPath(o.id)}>{o.displayName ?? a}</Link> : <code>{a}</code>}</span>;
          }) : <span className="muted">No adaptive response actions named</span>}
        </dd>
        <dt>Artifacts extracted</dt>
        <dd>
          {artifacts.length ? artifacts.map(([kind, fields], i) => (
            <span key={kind}>{i > 0 && "; "}{kind}: {fields.map((f, j) => <span key={f}>{j > 0 && ", "}<code>{f}</code></span>)}</span>
          )) : <span className="muted">None set</span>}
        </dd>
        <dt>Investigation profiles</dt>
        <dd>{profiles.length ? profiles.length.toLocaleString() : <span className="muted">None</span>}</dd>
      </dl>
    </section>
  );
}
