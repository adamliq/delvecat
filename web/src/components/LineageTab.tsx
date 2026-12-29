import { SourcetypeFieldLineage } from "./SourcetypeFieldLineage";
import { ownedBy } from "../lib/ownership";
import { byLabel } from "../lib/alpha";
import { ColumnLineage } from "./ColumnLineage";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import type { Entity, EntityType } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { pluralTypeLabel, typeLabel } from "../lib/labels";
import { downloadText, toCsv } from "../lib/health";
import { dependents, reachFirst, reachGroupsSteps, reliers, type ReachGroups } from "../lib/lineage";
import { useSliced } from "../lib/sliced";
import { entityPath } from "../lib/routes";
import { LineageGraph } from "./LineageGraph";
import { useFlow } from "../lib/useFlow";
import { defaultSearchRoles, noIndexSearches } from "../lib/indexFacts";

const SUMMARY_LIMIT = 12;
/** Objects added to the list at a time when it is shown in full (there can be tens of thousands). */
const LIST_PAGE = 200;

const MAX_DEPTH_OPTIONS = [1, 2, 3, 5, 20];

/** Upstream or downstream objects with type and depth filters and a CSV export. */
function ReachList(props: { title: string; entity: Entity; direction: "up" | "down"; catalog: Catalog; empty: string }) {
  const { title, entity, direction, catalog } = props;
  // From an index of a large catalog the walk meets hundreds of thousands of objects: it is
  // done a slice at a time, the list drawn when it is complete.
  const all = useSliced(() => reachGroupsSteps(catalog, entity.id, direction), [catalog, entity.id, direction]);
  if (!all) {
    return (
      <div className="rel-group">
        <h3>{title}</h3>
        <p className="muted small" role="status">Following the relationships…</p>
      </div>
    );
  }
  return <ReachListOf {...props} all={all} />;
}

function ReachListOf({ title, entity, direction, empty, all }: {
  title: string; entity: Entity; direction: "up" | "down"; catalog: Catalog; empty: string; all: ReachGroups;
}) {
  // How many are listed: a few, or (Show all) a page at a time.
  const [limit, setLimit] = useState(SUMMARY_LIMIT);
  const [type, setType] = useState("");
  const [depth, setDepth] = useState(20);
  const types = useMemo(() => [...new Set(all.groups.map((g) => g.type))].sort(), [all]);
  // The groups the filters keep, how many objects that is, and how many of each type.
  const { groups, total, counts } = useMemo(() => {
    const groups = all.groups.filter((g) => (!type || g.type === type) && g.depth <= depth);
    const counts = new Map<EntityType, number>();
    let total = 0;
    for (const g of groups) {
      counts.set(g.type, (counts.get(g.type) ?? 0) + g.items.length);
      total += g.items.length;
    }
    return { groups, total, counts };
  }, [all, type, depth]);
  // Only the rows shown are put in order (a list can be 100,000 long).
  const listed = useMemo(() => reachFirst(groups, limit), [groups, limit]);
  const next = limit === SUMMARY_LIMIT ? LIST_PAGE : limit + LIST_PAGE;

  const exportCsv = () => {
    const rows = reachFirst(groups, Infinity).map((r) => [
      r.depth, typeLabel(r.entity.type), r.entity.displayName ?? r.entity.name, r.entity.app,
      r.entity.instance, r.entity.annotations?.domain, (r.entity.annotations?.owners ?? []).join("; "),
      r.entity.health?.status ?? "ok", r.via ? r.via.displayName ?? r.via.name : entity.displayName ?? entity.name,
      r.entity.id,
    ]);
    const header = ["hops", "type", "name", "app", "instance", "domain", "owners", "health", "reached via", "id"];
    const safe = (entity.displayName ?? entity.name).replace(/[^A-Za-z0-9_-]+/g, "-").slice(0, 60);
    downloadText(`${direction === "down" ? "impact" : "upstream"}-${safe}.csv`, toCsv([header, ...rows]));
  };

  return (
    <div className="rel-group">
      <h3>{title} <span className="muted">({total}{total !== all.total ? ` of ${all.total}` : ""})</span></h3>
      {all.total === 0 ? (
        <p className="muted small">{empty}</p>
      ) : (
        <>
          <div className="reach-controls">
            <label className="sort">
              Type
              <select value={type} onChange={(e) => setType(e.target.value)}>
                <option value="">All</option>
                {byLabel(types, pluralTypeLabel).map((t) => <option key={t} value={t}>{pluralTypeLabel(t)}</option>)}
              </select>
            </label>
            <label className="sort">
              Within
              <select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
                {MAX_DEPTH_OPTIONS.map((d) => <option key={d} value={d}>{d === 20 ? "any distance" : `${d} hop${d > 1 ? "s" : ""}`}</option>)}
              </select>
            </label>
            <button type="button" className="btn btn-small" onClick={exportCsv} disabled={!total}>Download CSV</button>
          </div>
          <p className="small">
            {[...counts.entries()].map(([t, n]) => `${n} ${n === 1 ? typeLabel(t) : pluralTypeLabel(t)}`).join(", ")}
          </p>
          <ul className="plain-list">
            {listed.map((r) => (
              <li key={r.entity.id}>
                <span className="muted rel-type">{typeLabel(r.entity.type)}</span>{" "}
                <Link to={`${entityPath(r.entity.id)}?tab=lineage`}>{r.entity.displayName ?? r.entity.name}</Link>
                <span className="muted small"> · {r.depth} hop{r.depth > 1 ? "s" : ""}{r.via ? ` via ${r.via.displayName ?? r.via.name}` : ""}</span>
              </li>
            ))}
          </ul>
          {total > limit && (
            <button type="button" className="link-btn" onClick={() => setLimit(next)}>
              {total <= next
                ? `Show all ${total.toLocaleString()}`
                : `Show ${(next - limit).toLocaleString()} more of ${total.toLocaleString()}`}
            </button>
          )}
          {limit > SUMMARY_LIMIT && total > SUMMARY_LIMIT && (
            <>{total > limit ? " · " : ""}<button type="button" className="link-btn" onClick={() => setLimit(SUMMARY_LIMIT)}>Show fewer</button></>
          )}
        </>
      )}
    </div>
  );
}

function Depth({ label, value, onChange }: { label: string; value: number; onChange: (n: number) => void }) {
  return (
    <label className="sort">
      {label}
      <select value={value} onChange={(e) => onChange(Number(e.target.value))}>
        {[0, 1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n === 0 ? "none" : `${n} hop${n > 1 ? "s" : ""}`}</option>)}
      </select>
    </label>
  );
}

/** What depends on an object, for its Overview: direct users by type and how many more
 * depend on it through them, with the way to the full list. Counted, not listed: quick
 * even for an index thousands of objects depend on. Objects that rely on it without data
 * flowing (roles importing a role, users holding it, searches reading a field) count too. */
export function UsedBy({ catalog, entity, onShow }: { catalog: Catalog; entity: Entity; onShow: (tab: "lineage" | "relationships") => void }) {
  // Counted once the lineage index is ready: it is built after the page has drawn (on the
  // first object opened it can take a while on large catalogs).
  const ready = useFlow(catalog);
  const deps = useMemo(() => (ready ? dependents(catalog, entity.id) : undefined), [catalog, entity.id, ready]);
  const rely = useMemo(() => {
    if (!deps) return [];
    const flowing = new Set(deps.direct.map((e) => e.id));
    return reliers(catalog, entity.id).filter((r) => !flowing.has(r.entity.id));
  }, [catalog, entity.id, deps]);
  if (!deps) {
    return (
      <section>
        <h2>Used by</h2>
        <p className="muted small" role="status">Working it out…</p>
      </section>
    );
  }
  const { direct, total, capped } = deps;
  const roles = defaultSearchRoles(catalog, entity);
  // A user's scheduled searches and tokens depend on the account, though no data flows.
  const owned = entity.type === "user" ? ownedBy(catalog, entity).reduce((n, g) => n + g.items.length, 0) : 0;
  const counts = new Map<EntityType, number>();
  [...direct, ...rely.map((r) => r.entity)].forEach((e) => counts.set(e.type, (counts.get(e.type) ?? 0) + 1));
  const more = total - direct.length;
  return (
    <section>
      <h2>Used by</h2>
      {roles.length > 0 && <DefaultReaders catalog={catalog} entity={entity} roles={roles} />}
      {total === 0 && rely.length === 0 ? (
        roles.length ? null : owned ? <p className="muted small">Nothing reads from this user, but it owns {owned.toLocaleString()} object{owned === 1 ? "" : "s"}: see Owns below for what stops if the account is removed.</p>
          : <p className="muted small">Nothing in the catalog depends on this object.</p>
      ) : (
        <p>
          {[...counts.entries()].sort((a, b) => b[1] - a[1]).map(([t, n]) => `${n.toLocaleString()} ${n === 1 ? typeLabel(t) : pluralTypeLabel(t)}`).join(", ")}
          {more > 0 && <span className="muted"> · {more.toLocaleString()}{capped ? "+" : ""} more through them</span>}{" "}
          {total > 0 && <button type="button" className="btn btn-small" onClick={() => onShow("lineage")}>Show impact</button>}
          {rely.length > 0 && <>{" "}<button type="button" className="btn btn-small" onClick={() => onShow("relationships")}>Show relationships</button></>}
        </p>
      )}
    </section>
  );
}

/** An index searched by default for some roles: a search naming no index reads it for them. */
function DefaultReaders({ catalog, entity, roles }: { catalog: Catalog; entity: Entity; roles: Entity[] }) {
  const n = useMemo(() => noIndexSearches(catalog, entity).length, [catalog, entity]);
  return (
    <p>
      Searched by default for {roles.length === 1 ? "the role" : `${roles.length} roles`}{" "}
      {roles.slice(0, 8).map((r, i) => <span key={r.id}>{i ? ", " : ""}<Link to={entityPath(r.id)}>{r.name}</Link></span>)}
      {roles.length > 8 && <span className="muted"> and {roles.length - 8} more</span>}
      {n > 0
        ? <span className="muted"> · {n.toLocaleString()} search{n === 1 ? "" : "es"} on this stack name no index, so read it when someone holding one of them runs them</span>
        : <span className="muted"> · a search that names no index reads it for them</span>}
    </p>
  );
}

export function LineageTab({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  // ?focus=impact (Show impact on the Overview): what depends on this object, first.
  const [params] = useSearchParams();
  const impact = params.get("focus") === "impact";
  const [up, setUp] = useState(impact ? 0 : 2);
  const [down, setDown] = useState(2);
  const impactRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (impact) impactRef.current?.scrollIntoView({ block: "start" });
  }, [impact, entity.id]);
  const l = entity.lineage;

  return (
    <div className="stack">
      {l && (l.unresolved?.length || l.warnings?.length || l.implicitIndex || l.dynamic) ? (
        <section className="notice">
          <h2>Search diagnostics</h2>
          {l.unresolved?.length ? (
            <p>
              <strong>References not found in the catalog:</strong>{" "}
              {l.unresolved.map((u) => <code key={u} className="chip">{u}</code>)}
              <br />
              <span className="muted small">
                The object may have been deleted, renamed, never existed, or is not shared with this app.
              </span>
            </p>
          ) : null}
          {l.implicitIndex && (
            <p>
              <strong>No index specified.</strong>{" "}
              <span className="muted small">Splunk searches each user's default indexes, so results depend on who runs it.</span>
            </p>
          )}
          {l.dynamic && (
            <p className="muted small">Uses <code>$tokens$</code>: some references are only known when the dashboard runs.</p>
          )}
          {l.warnings?.length ? (
            <ul className="plain-list small">{l.warnings.map((w) => <li key={w}>{w}</li>)}</ul>
          ) : null}
        </section>
      ) : null}
      {l?.maybeFederated?.length ? (
        <p className="muted small">
          Index{l.maybeFederated.length === 1 ? "" : "es"} <CodeList names={l.maybeFederated} /> not
          found here: this stack has a transparent federated search provider, so {l.maybeFederated.length === 1 ? "it" : "they"} may be on the remote deployment.
        </p>
      ) : null}
      {l?.noData?.length ? (
        <p className="muted small">
          No data seen for sourcetype{l.noData.length === 1 ? "" : "s"} <CodeList names={l.noData} />: this search finds nothing there today.
        </p>
      ) : null}

      <section>
        <div className="results-bar">
          <h2>Lineage</h2>
          <div className="lineage-controls">
            <Depth label="Upstream" value={up} onChange={setUp} />
            <Depth label="Downstream" value={down} onChange={setDown} />
          </div>
        </div>
        <p className="muted small">Sources on the left, consumers on the right. Select an object to follow its lineage.</p>
        <LineageGraph catalog={catalog} id={entity.id} up={up} down={down} />
      </section>

      <ColumnLineage catalog={catalog} entity={entity} />

      {entity.type === "sourcetype" && <SourcetypeFieldLineage catalog={catalog} entity={entity} />}

      <section className="rel-grid">
        {impact ? (
          <>
            <div ref={impactRef} id="impact" className="scroll-target">
              <ReachList title="Impact (downstream)" entity={entity} direction="down" catalog={catalog}
                empty="Nothing downstream in the data flow." />
            </div>
            <ReachList title="Depends on (upstream)" entity={entity} direction="up" catalog={catalog}
              empty="Nothing upstream." />
          </>
        ) : (
          <>
            <ReachList title="Depends on (upstream)" entity={entity} direction="up" catalog={catalog}
              empty="Nothing upstream." />
            <ReachList title="Impact (downstream)" entity={entity} direction="down" catalog={catalog}
              empty="Nothing downstream in the data flow." />
          </>
        )}
      </section>
    </div>
  );
}

/** Names in code, the first few, then "and N more" (a data model of hundreds of datasets
 * names thousands of sourcetypes). */
function CodeList({ names, shown = 20 }: { names: string[]; shown?: number }) {
  const [all, setAll] = useState(false);
  const list = all ? names : names.slice(0, shown);
  return (
    <>
      {list.map((x, i) => <span key={x}>{i > 0 && ", "}<code>{x}</code></span>)}
      {names.length > shown && (
        <> <button type="button" className="link-btn small" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? "show fewer" : `and ${(names.length - shown).toLocaleString()} more`}
        </button></>
      )}
    </>
  );
}
