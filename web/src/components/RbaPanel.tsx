import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { entityPath } from "../lib/routes";

interface RiskObject { field?: string | null; type?: string | null; score?: number | null }
interface ThreatObject { field?: string | null; type?: string | null }
interface Factor { operation?: string | null; factor?: number | string | null; riskObjectType?: string | null; conditionFields?: string[] }

/** Property keys this panel shows, left out of the object's general properties. */
export const RBA_KEYS = new Set(["createsRisk", "riskObjects", "threatObjects", "riskMessage"]);

const factorText = (f: Factor) =>
  f.factor == null ? "" : f.operation === "multiply" ? `×${f.factor}` : f.operation === "add" ? `+${f.factor}` : String(f.factor);

/** A search's risk-based alerting: the risk events its risk action creates (risk objects
 * and scores, threat objects, message) and the ES risk factors that may adjust them. */
export function RbaPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const p = (entity.properties ?? {}) as { createsRisk?: boolean; riskObjects?: RiskObject[]; threatObjects?: ThreatObject[]; riskMessage?: string | null };
  if (!p.createsRisk) return null;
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
  const risky = entity.health?.checks?.filter((c) => c.check === "riskNoObject" || c.check === "riskNoScore") ?? [];

  return (
    <section className="rba-panel">
      <h2>Risk-based alerting</h2>
      {risky.map((c) => (
        <p key={c.check} className="status-label status-warning">! {c.message}</p>
      ))}
      <dl className="facts">
        {p.riskMessage ? (<><dt>Risk message</dt><dd><code>{p.riskMessage}</code></dd></>) : (<><dt>Risk message</dt><dd className="muted">None set</dd></>)}
      </dl>
      <h3>Risk objects <span className="muted small">({risks.length})</span></h3>
      {risks.length ? (
        <table className="mini-table">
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
        <table className="mini-table">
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
