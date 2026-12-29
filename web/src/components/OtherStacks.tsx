import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { describe, onOtherStacks } from "../lib/fingerprints";
import { entityPath } from "../lib/routes";
import { wholeCatalog } from "../lib/stacks";

/** The same object on the other stacks: whether its settings are the same, by fingerprint. */
export function OtherStacks({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const others = onOtherStacks(catalog.bundle, entity);
  if (!others.length) return null;
  const there = others.filter((o) => o.entity);
  const missing = others.filter((o) => !o.entity);
  // With one stack chosen in the header, the others' objects are not in this catalog.
  const linked = wholeCatalog(catalog.bundle) === catalog.bundle;
  return (
    <section>
      <h2>On other stacks</h2>
      {there.length > 0 ? (
        <table className="mini-table"><caption className="visually-hidden">On other stacks</caption>
          <thead><tr><th>Stack</th><th>Compared with this one</th></tr></thead>
          <tbody>
            {there.map((o) => (
              <tr key={o.instance}>
                <td>{linked && o.entity ? <Link to={entityPath(o.entity.id)}>{o.name}</Link> : o.name}</td>
                <td>{o.state === "different" ? <span className="chip chip-warn">{describe(o)}</span> : describe(o)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p>No other stack has this object.</p>
      )}
      {there.length > 0 && missing.length > 0 && <p className="small">Not on {missing.map((o) => o.name).join(", ")}.</p>}
      <p className="muted small">
        Compared by a fingerprint of all its settings as Splunk reports them, also those the catalog does not keep (a
        search&apos;s alert threshold, its display settings); left out: what changes by itself, an input&apos;s host name, and
        secrets. Not compared: copies built before fingerprints, or by a version with other rules. Enabled or not,
        sharing and roles are compared apart. <Link to={`/stacks?a=${encodeURIComponent(entity.instance)}`}>Compare two stacks</Link>
      </p>
    </section>
  );
}
