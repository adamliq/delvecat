import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { describe, onOtherStacks } from "../lib/fingerprints";
import { entityPath } from "../lib/routes";
import { wholeCatalog } from "../lib/stacks";
import { appOnOtherStacks, FLAG_LABEL, ownCell } from "../lib/appVersionMatrix";

/** The same object on the other stacks: whether its settings are the same, by fingerprint. */
export function OtherStacks({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  if (entity.type === "app") return <AppOnOtherStacks catalog={catalog} entity={entity} />;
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

/** An app on the other stacks: its version there (apps have no settings fingerprint), matched
 * by Splunkbase id where known, else by folder name, as the Stacks page's Apps tab does. */
function AppOnOtherStacks({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const others = appOnOtherStacks(catalog, entity);
  if (!others.length) return null;
  const there = others.filter((o) => o.entity);
  const missing = others.filter((o) => !o.entity);
  const linked = wholeCatalog(catalog.bundle) === catalog.bundle;
  const mine = ownCell(catalog, entity);
  return (
    <section>
      <h2>On other stacks</h2>
      {there.length > 0 ? (
        <table className="mini-table"><caption className="visually-hidden">On other stacks</caption>
          <thead><tr><th>Stack</th><th>Version</th><th>Compared with this one</th></tr></thead>
          <tbody>
            {there.map((o) => (
              <tr key={o.instance}>
                <td>{linked && o.entity ? <Link to={entityPath(o.entity.id)}>{o.name}</Link> : o.name}</td>
                <td>{o.version ?? <span className="muted">not known</span>}</td>
                <td>{o.version && mine?.version && o.version !== mine.version
                  ? <span className="chip chip-warn">Other version (this one: {mine.version})</span>
                  : o.version && mine?.version ? "Same version" : "Not compared"}
                {o.flags.filter((f) => f !== "differs").map((f) => <span key={f} className="chip chip-warn">{FLAG_LABEL[f]}</span>)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p>No other stack has this app.</p>
      )}
      {there.length > 0 && missing.length > 0 && <p className="small">Not on {missing.map((o) => o.name).join(", ")}.</p>}
      <p className="muted small">
        Matched by Splunkbase id where the Splunkbase Version Catalog knows the app, else by folder name; compared by version. <Link to="/stacks?view=apps">Every app&apos;s version, by stack and deployment server</Link>
      </p>
    </section>
  );
}
