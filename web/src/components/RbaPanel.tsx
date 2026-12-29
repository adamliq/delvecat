import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { entityPath } from "../lib/routes";
import { inOrder } from "../lib/order";

interface RiskObject { field?: string | null; type?: string | null; score?: number | null }
interface ThreatObject { field?: string | null; type?: string | null }
interface Factor { operation?: string | null; factor?: number | string | null; riskObjectType?: string | null; conditionFields?: string[] }

/** Property keys this panel shows, left out of the object's general properties. */
export const RBA_KEYS = new Set([
  "createsRisk", "riskObjects", "threatObjects", "riskMessage",
  "rbaRole", "incidentRules", "incidentThresholds", "incidentWindow", "riskRuleCount", "readsFindings",
]);

export const ROLE_LABELS: Record<string, string> = {
  riskOnly: "Risk rule (risk only)",
  riskAndFinding: "Risk rule that also makes findings",
  incidentRule: "Finding-based detection (incident rule: turns risk or findings into findings)",
};

interface RbaProps {
  createsRisk?: boolean; riskObjects?: RiskObject[]; threatObjects?: ThreatObject[]; riskMessage?: string | null;
  rbaRole?: string; incidentRules?: string[]; incidentThresholds?: string[]; incidentWindow?: string | null; riskRuleCount?: number;
}
interface RiskUsage { riskEvents?: number; riskScoreTotal?: number; lastRisk?: string | null; riskWindow?: string | null }

const factorText = (f: Factor) =>
  f.factor == null ? "" : f.operation === "multiply" ? `×${f.factor}` : f.operation === "add" ? `+${f.factor}` : String(f.factor);

/** A search's risk-based alerting: the risk events its risk action creates (risk objects
 * and scores, threat objects, message) and the ES risk factors that may adjust them. */
export function RbaPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const p = (entity.properties ?? {}) as RbaProps;
  if (p.rbaRole === "incidentRule") return <IncidentRulePanel catalog={catalog} entity={entity} p={p} />;
  if (!p.createsRisk) return null;
  const u = (entity.usage ?? {}) as RiskUsage;
  const reached = (p.incidentRules ?? []).map((id) => catalog.byId.get(id)).filter((x): x is Entity => !!x);
  const risks = p.riskObjects ?? [];
  const threats = p.threatObjects ?? [];
  const types = new Set(risks.map((r) => r.type).filter(Boolean));
  // ES risk factors on this stack that can apply: those for one of these object types, or
  // for any type.
  const factors = catalog.ofType("riskFactor").filter((f) => {
    if (f.instance !== entity.instance || f.disabled) return false;
    const t = (f.properties as Factor | undefined)?.riskObjectType;
    return !t || types.has(t);
  });
  const risky = entity.health?.checks?.filter((c) => c.check.startsWith("risk")) ?? [];

  return (
    <section className="rba-panel">
      <h2>Risk-based alerting</h2>
      {risky.map((c) => (
        <p key={c.check} className="status-label status-warning">! {c.message}</p>
      ))}
      <dl className="facts">
        {p.rbaRole && (<><dt>Role</dt><dd>{ROLE_LABELS[p.rbaRole] ?? p.rbaRole}</dd></>)}
        {p.incidentRules && (
          <>
            <dt>Incident rules its risk reaches</dt>
            <dd>
              {reached.length ? (
                reached.map((r, i) => (
                  <span key={r.id}>{i > 0 && ", "}<Link to={entityPath(r.id)}>{r.displayName ?? r.name}</Link></span>
                ))
              ) : (
                <span className="muted">None enabled on this stack</span>
              )}
            </dd>
          </>
        )}
        {u.riskEvents != null && (
          <>
            <dt>Risk events{u.riskWindow ? ` (${u.riskWindow.replace(/^-/, "last ")})` : ""}</dt>
            <dd>
              {u.riskEvents.toLocaleString()}
              {u.riskScoreTotal ? <span className="muted small"> · total score {u.riskScoreTotal.toLocaleString()}</span> : null}
              {u.lastRisk ? <span className="muted small"> · last {u.lastRisk.slice(0, 16).replace("T", " ")}</span> : null}
            </dd>
          </>
        )}
        {p.riskMessage ? (<><dt>Risk message</dt><dd><code>{p.riskMessage}</code></dd></>) : (<><dt>Risk message</dt><dd className="muted">None set</dd></>)}
      </dl>
      <h3>Risk objects <span className="muted small">({risks.length})</span></h3>
      {risks.length ? (
        <table className="mini-table"><caption className="visually-hidden">Risk objects</caption>
          <thead><tr><th>Field</th><th>Type</th><th>Score</th></tr></thead>
          <tbody>
            {risks.map((r, i) => (
              <tr key={i}>
                <td><code>{r.field}</code></td>
                <td>{r.type ?? <span className="muted">—</span>}</td>
                <td>{r.score ? r.score : <span className="status-label status-warning">! {r.score === 0 ? "0" : "No score"}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="muted small">No risk object: the risk events are attributed to nobody.</p>
      )}
      <h3>Threat objects <span className="muted small">({threats.length})</span></h3>
      {threats.length ? (
        <table className="mini-table"><caption className="visually-hidden">Threat objects</caption>
          <thead><tr><th>Field</th><th>Type</th></tr></thead>
          <tbody>
            {threats.map((t, i) => (
              <tr key={i}><td><code>{t.field}</code></td><td>{t.type ?? <span className="muted">—</span>}</td></tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="muted small">None: the risk events name no threat (an IP address, file hash, process...) to correlate on.</p>
      )}
      {factors.length > 0 && (
        <>
          <h3>Risk factors that may adjust these scores <span className="muted small">({factors.length})</span></h3>
          <ul className="plain-list">
            {factors.map((f) => {
              const fp = (f.properties ?? {}) as Factor;
              return (
                <li key={f.id}>
                  <Link to={entityPath(f.id)}>{f.displayName ?? f.name}</Link>{" "}
                  <strong>{factorText(fp)}</strong>
                  <span className="muted small">
                    {fp.riskObjectType ? ` · ${fp.riskObjectType} objects` : " · any object"}
                    {fp.conditionFields?.length ? ` · when ${fp.conditionFields.join(", ")} match` : ""}
                  </span>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}

/** An incident rule: the thresholds and window it applies to risk, and the risk rules
 * whose events it reads. */
function IncidentRulePanel({ catalog, entity, p }: { catalog: Catalog; entity: Entity; p: RbaProps }) {
  const searches = ["savedSearch", "correlationSearch"].flatMap((t) => catalog.ofType(t));
  const byName = (a: Entity, b: Entity) => inOrder(a.displayName ?? a.name, b.displayName ?? b.name);
  const riskFeeders = searches.filter((e) => ((e.properties as RbaProps | undefined)?.incidentRules ?? []).includes(entity.id)).sort(byName);
  const findingFeeders = searches
    .filter((e) => (((e.properties as { findingRules?: string[] } | undefined)?.findingRules) ?? []).includes(entity.id))
    .sort(byName);
  const readsFindings = (p as { readsFindings?: boolean }).readsFindings === true;
  const list = (feeders: Entity[], none: string) => {
    const shown = feeders.slice(0, 50);
    return shown.length ? (
      <ul className="plain-list">
        {shown.map((f) => (
          <li key={f.id}>
            <Link to={entityPath(f.id)}>{f.displayName ?? f.name}</Link>
            {f.disabled && <span className="muted small"> · disabled</span>}
          </li>
        ))}
        {feeders.length > shown.length && <li className="muted small">and {feeders.length - shown.length} more</li>}
      </ul>
    ) : (
      <p className="muted small">{none}</p>
    );
  };
  return (
    <section className="rba-panel">
      <h2>Risk-based alerting</h2>
      <dl className="facts">
        <dt>Role</dt><dd>{ROLE_LABELS.incidentRule}</dd>
        <dt>Thresholds</dt>
        <dd>{p.incidentThresholds?.length ? p.incidentThresholds.map((t, i) => <span key={t}>{i > 0 && " and "}<code>{t}</code></span>) : <span className="muted">None found in its SPL</span>}</dd>
        <dt>Window</dt><dd>{p.incidentWindow ? <code>{p.incidentWindow}</code> : <span className="muted">Not set</span>}</dd>
        {p.riskRuleCount != null && (<><dt>Enabled risk rules on this stack</dt><dd>{p.riskRuleCount.toLocaleString()}</dd></>)}
      </dl>
      {(riskFeeders.length > 0 || !readsFindings) && (
        <>
          <h3>Risk rules whose events it reads <span className="muted small">({riskFeeders.length})</span></h3>
          {list(riskFeeders, "No search on this stack writes risk this rule reads.")}
        </>
      )}
      {readsFindings && (
        <>
          <h3>Detections whose findings it reads <span className="muted small">({findingFeeders.length})</span></h3>
          {list(findingFeeders, "No other search on this stack makes findings it reads.")}
        </>
      )}
    </section>
  );
}
