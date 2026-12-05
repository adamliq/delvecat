import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { entityPath } from "../lib/routes";
import { inOrder } from "../lib/order";

type Obj = Record<string, unknown>;
const observed = (e: Entity) => (((e.properties ?? {}) as Obj).observed ?? {}) as Obj;
const events = (e: Entity) => Number(observed(e).eventCount ?? 0);
const SHOWN = 25;

/** Which hosts send a sourcetype, or which sourcetypes a host sends (``host feeds
 * sourcetype``, from the build's hostSourcetypes part). A sourcetype links to the hosts that
 * sent it the most events, up to the build's limit; its hostCount says how many sent it. */
export function HostSourcetypes({ catalog, entity, onAll }: { catalog: Catalog; entity: Entity; onAll: () => void }) {
  const isSt = entity.type === "sourcetype";
  const linked = useMemo(() => {
    if (entity.type !== "sourcetype" && entity.type !== "host") return [];
    const other = isSt ? "host" : "sourcetype";
    const xs = isSt ? catalog.edgesTo(entity.id) : catalog.edgesFrom(entity.id);
    const out: Entity[] = [];
    for (const x of xs) {
      if (x.type !== "feeds") continue;
      const o = catalog.byId.get(isSt ? x.from : x.to);
      if (o?.type === other) out.push(o);
    }
    return out.sort((a, b) => events(b) - events(a) || inOrder(a.name, b.name));
  }, [catalog, entity, isSt]);
  if (entity.type !== "sourcetype" && entity.type !== "host") return null;
  const total = Number(observed(entity)[isSt ? "hostCount" : "sourcetypeCount"] ?? NaN);
  if (!linked.length && !(total > 0)) return null;
  const all = Number.isFinite(total) ? Math.max(total, linked.length) : linked.length;
  const what = isSt ? "host" : "sourcetype";
  const window = String(observed(entity).window ?? "");
  return (
    <section aria-labelledby="hs-h">
      <h2 id="hs-h">{isSt ? "Hosts sending it" : "Sourcetypes it sends"} <span className="muted small">({all.toLocaleString()})</span></h2>
      <p className="muted small">
        {isSt
          ? `${all.toLocaleString()} ${all === 1 ? "host" : "hosts"} sent events of this sourcetype`
          : `It sent events of ${all.toLocaleString()} ${all === 1 ? "sourcetype" : "sourcetypes"}`}
        {window ? ` in the inventory window (${window})` : ""}.
        {linked.length < all &&
          (isSt
            ? ` The ${linked.length.toLocaleString()} that sent the most events are linked; the rest are counted only (the build's limit of hosts per sourcetype, or hosts the host limit left out).`
            : ` ${linked.length.toLocaleString()} ${linked.length === 1 ? "is" : "are"} linked; for the others, this host is not among the hosts that sent them the most events, within the build's limit.`)}
      </p>
      {linked.length > 0 && (
        <ul className="link-cloud">
          {linked.slice(0, SHOWN).map((o) => (
            <li key={o.id}><Link to={entityPath(o.id)}>{o.displayName ?? o.name}</Link></li>
          ))}
          {linked.length > SHOWN && (
            <li><button type="button" className="link-btn" onClick={onAll}>all {linked.length.toLocaleString()} linked {what}s</button></li>
          )}
        </ul>
      )}
    </section>
  );
}
