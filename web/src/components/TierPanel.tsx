import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import type { Entity } from "../generated/catalog";
import { entityPath, searchPath } from "../lib/routes";
import { wholeCatalog } from "../lib/stacks";
import { passedOnIn, passedOnTo, tierFacts } from "../lib/tiers";

const str = (v: unknown) => (typeof v === "string" ? v : undefined);

/** On deployment clients and apps: how they sit in a tiered deployment server setup. */
export function TierPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const p = (entity.properties ?? {}) as Record<string, unknown>;
  const lines: ReactNode[] = [];
  // The other deployment servers are other stacks: with one stack chosen in the header they
  // are not in this catalog, so they are looked up in the whole one.
  const whole = wholeCatalog(catalog.bundle);
  const inst = (id: string) => whole.instances.find((i) => i.id === id);
  const instName = (id: string) => inst(id)?.name ?? id;
  // Searches of another stack find nothing while one is chosen: its name is shown unlinked.
  const here = (id: string) => catalog.bundle.instances.some((i) => i.id === id);
  const searchLink = (id: string, text: ReactNode, type?: string) =>
    here(id) ? <Link to={searchPath(type ? { instance: id, type } : { instance: id })}>{text}</Link> : <>{text}</>;
  if (entity.type === "deploymentClient") {
    const ds = str(p.deploymentServerInstance);
    if (ds) {
      const t = tierFacts(inst(ds));
      lines.push(
        <>This client is the deployment server {searchLink(ds, instName(ds))}
          {t?.tier ? <> (tier {t.tier})</> : null}. {t?.relaysApps === false
            ? "It installs the apps it gets here itself; it does not pass them on."
            : <>It passes the apps it gets here on to {searchLink(ds, "its own clients", "deploymentClient")}.</>}</>,
      );
    }
    const moved = str(p.movedTo);
    if (moved) {
      lines.push(<>Moved to the deployment server {searchLink(moved, instName(moved), "deploymentClient")}, which it now phones home to; this record is from before.</>);
    }
  }
  if (entity.type === "deploymentApp") {
    const from = str(p.receivedFrom);
    const up = from ? catalog.byId.get(from) ?? whole.entities.find((e) => e.id === from) : undefined;
    if (from) {
      lines.push(<>Received from <Link to={entityPath(from)}>{up?.name ?? from}</Link> on the upstream deployment server {instName(up?.instance ?? from.split(":")[0])}: change it there, as changes made here are replaced at the next phone home.</>);
    } else if (p.origin === "local") {
      lines.push(<>Managed on this deployment server only: it does not come from the upstream deployment server.</>);
    }
    // Copies on other tiers (other stacks): the edges to them are in the whole catalog only.
    const down = whole === catalog.bundle ? passedOnTo(catalog, entity) : passedOnIn(whole, entity);
    if (down.length) {
      lines.push(<>Passed on through {down.length === 1 ? "the deployment server" : "the deployment servers"}{" "}
        {down.map((d, i) => <span key={d.id}>{i ? ", " : ""}<Link to={entityPath(d.id)}>{instName(d.instance)}</Link></span>)}.</>);
    }
  }
  if (!lines.length) return null;
  return (
    <section className="tier-panel" aria-label="Deployment tiers">
      {lines.map((l, i) => <p key={i} className="small">{l}</p>)}
    </section>
  );
}
