import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { isDetection, STATE_LABELS } from "../lib/coverage";
import { automationGapSteps, routeHere } from "../lib/automationGap";
import { entityPath } from "../lib/routes";
import { useSliced } from "../lib/sliced";
import { FILTER_LABELS, tuningOf } from "../lib/tuning";
import { StackTag } from "./StackTag";

/** Detection planning parts of an object's page: a detection's Tuning block, and on a SOAR
 * playbook the unautomated detections that could route to it. */
export function DetectionExtras({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  if (isDetection(entity)) return <TuningPanel catalog={catalog} entity={entity} />;
  if (entity.type === "soarPlaybook" && (entity.properties as { playbookType?: string } | undefined)?.playbookType !== "input") return <RouteHerePanel catalog={catalog} entity={entity} />;
  return null;
}

const FILTER_TONE: Record<string, string> = { default: "", tuned: "status-good", dropsAll: "status-critical", missing: "status-warning" };

/** Every way the detection is tuned: its ESCU filter macro, the suppressions in force on it,
 * its throttling and the risk factors that adjust its risk scores. */
export function TuningPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const t = tuningOf(catalog, entity);
  const f = t.filter;
  const nothing = !f && !t.mutedBy.length && !t.throttle && !t.riskFactors.length;
  return (
    <section className="tuning-panel" aria-labelledby="tuning-title">
      <h2 id="tuning-title">Tuning</h2>
      {nothing ? <p className="muted small">No filter macro, suppression, throttling or risk factor tunes this detection.</p> : (
        <dl className="facts">
          <dt>Filter macro</dt>
          <dd>
            {f ? (
              <>
                {f.entity ? <Link to={entityPath(f.entity.id)}>{f.name}</Link> : <code>{f.name}</code>}{" "}
                <span className={`status-label ${FILTER_TONE[f.state]}`}>{f.state === "dropsAll" ? "! " : f.state === "tuned" ? "✓ " : ""}{FILTER_LABELS[f.state]}</span>
                {f.definition !== undefined && f.state !== "default" && <div className="small"><code>{f.definition.length > 200 ? `${f.definition.slice(0, 200)}…` : f.definition || "(empty)"}</code></div>}
                {f.state === "default" && <div className="muted small">As ESCU ships it: nothing is excluded. Tune the detection by editing this macro.</div>}
                {f.state === "dropsAll" && <div className="small">It drops every result: the detection can never make a finding.</div>}
                {f.state === "missing" && <div className="muted small">The search calls it, but it is not in the catalog (see the broken reference).</div>}
                {f.lookups.length > 0 && <div className="small">Reads {f.lookups.map((l, i) => <span key={l.id}>{i > 0 && ", "}<Link to={entityPath(l.id)}>{l.name}</Link></span>)}</div>}
              </>
            ) : <span className="muted small">It calls no _filter macro.</span>}
          </dd>
          <dt>Suppressions</dt>
          <dd>
            {t.mutedBy.length ? (
              <ul className="plain-list small">
                {t.mutedBy.map((m) => (
                  <li key={m.entity.id}><Link to={entityPath(m.entity.id)}>{m.entity.name}</Link>: {m.whole ? "all of its findings" : "some of its findings"}{m.end ? `, until ${m.end.slice(0, 10)}` : ", with no end"}</li>
                ))}
              </ul>
            ) : <span className="muted small">None in force</span>}
          </dd>
          <dt>Throttling</dt>
          <dd>
            {t.throttle ? (
              <span className="small">Quiet {t.throttle.period ? `for ${t.throttle.period}` : ""} after a firing{t.throttle.fields.length ? `, per ${t.throttle.fields.join(", ")}` : ""}</span>
            ) : <span className="muted small">None</span>}
          </dd>
          <dt>Risk factors</dt>
          <dd>
            {t.riskFactors.length ? t.riskFactors.map((r, i) => <span key={r.id}>{i > 0 && ", "}<Link to={entityPath(r.id)}>{r.displayName ?? r.name}</Link></span>)
              : <span className="muted small">None apply to its risk objects</span>}
          </dd>
        </dl>
      )}
    </section>
  );
}

/** Suggestions on a playbook page: detections that reach no automated response and share an
 * analytic story with what starts this playbook, or carry one of its labels in their name. */
export function RouteHerePanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const gap = useSliced(() => automationGapSteps(catalog), [catalog]);
  if (!gap) return null;
  const list = routeHere(catalog, gap, entity);
  if (!list.length) return null;
  return (
    <section aria-labelledby="route-here-title">
      <h2 id="route-here-title">Detections that could route here</h2>
      <p className="muted small">Suggestions: enabled detections that reach no playbook, automation rule or response action, and share an analytic story or a label with this playbook. Check what each finds before routing it.</p>
      <ul className="plain-list">
        {list.map(({ row, why }) => (
          <li key={row.d.entity.id}>
            <Link to={entityPath(row.d.entity.id)}>{row.d.entity.displayName ?? row.d.entity.name}</Link><StackTag instance={row.d.entity.instance} />{" "}
            <span className="muted small">{row.count ? `${row.count.toLocaleString()} ${row.kind}${row.window ? ` in ${row.window.replace(/^-/, "the last ")}` : ""}` : `no ${row.kind} recorded`} · {STATE_LABELS[row.d.state]} · {why}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}
