import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { inOrder } from "../lib/order";
import { entityPath } from "../lib/routes";

const CLIENTS_SHOWN = 10;

/** An input sent by a deployment server: the apps that carry it, the server classes that
 * deploy them and the clients that got them. */
export function DeployedBy({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const apps = catalog.edgesTo(entity.id)
    .filter((e) => e.type === "deploys")
    .map((e) => catalog.byId.get(e.from))
    .filter((e): e is Entity => !!e && e.type === "deploymentApp");
  if (!apps.length) return null;
  const by = (list: (Entity | undefined)[]) => [...new Map(list.filter((e): e is Entity => !!e).map((e) => [e.id, e])).values()]
    .sort((a, b) => inOrder(a.displayName ?? a.name, b.displayName ?? b.name));
  return (
    <section>
      <h2>Deployed by</h2>
      {apps.map((app) => {
        const classes = by(catalog.edgesTo(app.id).filter((e) => e.type === "deploys").map((e) => catalog.byId.get(e.from)).filter((e) => e?.type === "serverClass"));
        const clients = by(catalog.edgesFrom(app.id).filter((e) => e.type === "deploys").map((e) => catalog.byId.get(e.to)).filter((e) => e?.type === "deploymentClient"));
        return (
          <dl className="facts" key={app.id}>
            <div className="fact-pair"><dt>Deployment app</dt><dd><Link to={entityPath(app.id)}>{app.displayName ?? app.name}</Link></dd></div>
            <div className="fact-pair">
              <dt>Server classes</dt>
              <dd>{classes.length ? classes.map((c, i) => <span key={c.id}>{i ? ", " : ""}<Link to={entityPath(c.id)}>{c.displayName ?? c.name}</Link></span>) : <span className="muted">none deploys it</span>}</dd>
            </div>
            <div className="fact-pair">
              <dt>Clients</dt>
              <dd>
                {clients.length ? <>
                  {clients.length.toLocaleString()}:{" "}
                  {clients.slice(0, CLIENTS_SHOWN).map((c, i) => <span key={c.id}>{i ? ", " : ""}<Link to={entityPath(c.id)}>{c.displayName ?? c.name}</Link></span>)}
                  {clients.length > CLIENTS_SHOWN && <span className="muted"> and {(clients.length - CLIENTS_SHOWN).toLocaleString()} more</span>}
                </> : <span className="muted">none yet</span>}
              </dd>
            </div>
          </dl>
        );
      })}
    </section>
  );
}
