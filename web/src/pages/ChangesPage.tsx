import { balanceTiles } from "../components/StatTile";
import { byLabel } from "../lib/alpha";
import { useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { DataTable } from "../components/DataTable";
import { LazyDetails } from "../components/LazyDetails";
import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { pluralTypeLabel, typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { useUrlState } from "../lib/urlState";

import type { Catalog } from "../lib/catalog";
import { buildChanges, buildPoints, capabilityChanges, changesByType, combineChanges, combineRelationships, type BuildChanges, type ChangedLink, type DiffRow, type RangeChanges } from "../lib/changes";
export type { DiffRow };

import { changeWords, DiffTable, keyLabel } from "../components/DiffTable";
import { StackTag } from "../components/StackTag";
import { impact } from "../lib/lineage";
import { inOrder } from "../lib/order";
import { ChangesPlatform } from "../components/ChangesPlatform";
import { ChangesSchemas } from "../components/ChangesSchemas";
import { oneOf } from "../lib/params";
import { onTabKeys } from "../lib/tabKeys";
import "./ChangesPage.css";

export { DiffTable };

/** An object added or modified in a build: as it is now, or, gone since, its type and name. */
export interface ChangedRow {
  id: string;
  type: string;
  entity?: Entity;
  name?: string;
}

/** Objects added or modified in an older build may have gone since: they still count, named
 * from the newer build that removed them (else from their id, instance:type:name). */
export function changedRow(catalog: Catalog, builds: BuildChanges[], pick: number, id: string, gone = removedSince(builds, pick)): ChangedRow {
  const e = catalog.byId.get(id);
  if (e) return { id, type: e.type, entity: e };
  const r = gone.get(id);
  if (r) return { id, type: r.type, name: r.name };
  const [, type = "", ...rest] = id.split(":");
  return { id, type, name: rest.join(":") || id };
}

/** Objects the newer builds (before ``pick``) removed, by id: the newest build's record of each. */
export function removedSince(builds: BuildChanges[], pick: number): Map<string, BuildChanges["removed"][number]> {
  const out = new Map<string, BuildChanges["removed"][number]>();
  for (const b of builds.slice(0, pick)) for (const r of b.removed) if (!out.has(r.id)) out.set(r.id, r);
  return out;
}

/** Modified objects shown a page at a time (a build can modify thousands). */
const MODIFIED_PAGE = 200;

function Paged<T>({ items, render }: { items: T[]; render: (x: T) => ReactNode }) {
  const [n, setN] = useState(MODIFIED_PAGE);
  return (
    <>
      <ul className="plain-list">{items.slice(0, n).map(render)}</ul>
      {items.length > n && (
        <p className="small">
          <span className="muted">Showing {n.toLocaleString()} of {items.length.toLocaleString()}.</span>{" "}
          <button type="button" className="link-btn" onClick={() => setN(n + MODIFIED_PAGE)}>Show {Math.min(MODIFIED_PAGE, items.length - n).toLocaleString()} more</button>
        </p>
      )}
    </>
  );
}

/** A range of builds worked out for the page: rows named and sorted, by type, capabilities. */
function rangeView(catalog: Catalog, builds: BuildChanges[], to: number, from: number) {
  const changes: RangeChanges | undefined = combineChanges(builds, to, from);
  if (!changes) return undefined;
  const rels = combineRelationships(builds, to, from);
  const gone = removedSince(builds, to);
  const row = (id: string) => changedRow(catalog, builds, to, id, gone);
  const added = changes.added.map(row);
  const modified = changes.modified.map(row);
  const removed = [...changes.removed];
  // By type, then name: related objects together.
  const nameOf = (r: ChangedRow) => (r.entity ? r.entity.displayName ?? r.entity.name : r.name ?? r.id);
  const order = (a: ChangedRow, b: ChangedRow) => inOrder(a.type, b.type) || inOrder(nameOf(a), nameOf(b));
  added.sort(order); modified.sort(order);
  removed.sort((a, b) => inOrder(a.type, b.type) || inOrder(a.name, b.name));
  const typeOf = new Map([...added, ...modified].map((r) => [r.id, r.type]));
  const byType = changesByType(changes, (id) => typeOf.get(id) ?? "");
  const types = byType.map((t) => t.type).sort();
  const caps = capabilityChanges(changes, (id) => {
    const e = catalog.byId.get(id);
    if (e) return { type: e.type, name: e.name };
    const [, type = "", ...rest] = id.split(":");
    return { type, name: rest.join(":") };
  });
  // Capabilities by name (the first of a name, as a search through them would find).
  const capByName = new Map<string, Entity>();
  for (const e of catalog.ofType("capability")) if (!capByName.has(e.name)) capByName.set(e.name, e);
  const relCounts = rels ? Object.entries(rels.counts).sort((a, b) => ((b[1].added ?? 0) + (b[1].removed ?? 0)) - ((a[1].added ?? 0) + (a[1].removed ?? 0))) : [];
  return { changes, rels, relCounts, added, modified, removed, byType, types, caps, capByName };
}

/** The views of a range: every object, platform changes summed up, field drift. */
const TABS = [
  ["objects", "Objects"],
  ["platform", "Platform"],
  ["schemas", "Schemas"],
] as const;
const TAB_IDS = TABS.map(([id]) => id);

/** Everything that changed between two builds (by default the previous one and this one):
 * added, modified (with what changed) and removed objects, by type. */
export function ChangesPage() {
  const { catalog } = useCatalog();
  const builds = useMemo(() => buildChanges(catalog), [catalog]);
  const points = useMemo(() => buildPoints(builds), [builds]);
  const [params, setParams] = useUrlState();
  const type = params.get("type") ?? "";
  const tab = oneOf(params.get("tab"), TAB_IDS, "objects");
  const setType = (v: string) => setParams({ type: v || null });
  const last = Math.max(0, points.length - 1);
  const clamp = (v: number, lo: number, hi: number) => Math.min(Math.max(lo, v), hi);
  // "build" (one build against the one before) is the older address of a range.
  const legacy = params.get("build");
  let to = clamp(Number(params.get("to") ?? legacy ?? 0) || 0, 0, Math.max(0, last - 1));
  let from = clamp(Number(params.get("from") ?? (legacy ? Number(legacy) + 1 : to + 1)) || to + 1, 1, last);
  if (from <= to) from = to + 1;
  if (from > last) { from = last; to = Math.min(to, last - 1); }
  const setRange = (f: number, t: number) => setParams({ from: f === t + 1 && t === 0 ? null : String(f), to: t === 0 ? null : String(t), build: null });
  const view = useMemo(() => rangeView(catalog, builds, to, from), [catalog, builds, to, from]);
  // The type picked applies only while its select is shown (and offers it).
  const types = view?.types ?? [];
  const shownType = types.length > 1 && types.includes(type) ? type : "";
  // Each list filtered once by the type chosen.
  const shown = useMemo(() => {
    const keep = (t: string) => !shownType || t === shownType;
    return {
      added: view?.added.filter((e) => keep(e.type)) ?? [],
      modified: view?.modified.filter((e) => keep(e.type)) ?? [],
      removed: view?.removed.filter((r) => keep(r.type)) ?? [],
    };
  }, [view, shownType]);
  if (!view) {
    return (
      <div className="stack">
        <h1>Changes</h1>
        <p className="muted">This is the first build of this catalog: there is nothing to compare with yet.</p>
      </div>
    );
  }
  const { changes, rels, relCounts, added, modified, removed, byType, caps, capByName } = view;
  const details = changes.details;
  const name = (r: ChangedRow) => r.entity
    ? <><span className="muted rel-type">{typeLabel(r.entity.type)}</span> <Link to={entityPath(r.id)}>{r.entity.displayName ?? r.entity.name}</Link></>
    : <><span className="muted rel-type">{typeLabel(r.type as Entity["type"])}</span> {r.name} <span className="muted small">(removed since)</span></>;
  // In a summary that opens and closes: the name as text (a link there would sit inside the
  // summary's own control), with the link inside.
  const label = (r: ChangedRow) => <><span className="muted rel-type">{typeLabel((r.entity?.type ?? r.type) as Entity["type"])}</span> {r.entity ? r.entity.displayName ?? r.entity.name : r.name}{!r.entity && <span className="muted small"> (removed since)</span>}</>;
  const when = (i: number) => new Date(points[i]).toLocaleString();
  const multi = catalog.bundle.instances.length > 1;
  const stackCol = multi ? [{ label: "Stack", value: (r: ChangedRow) => catalog.bundle.instances.find((i) => i.id === (r.entity?.instance ?? r.id.split(":")[0]))?.name ?? r.id.split(":")[0] }] : [];

  return (
    <div className="stack">
      <div>
        <h1>Changes</h1>
        <p className="lede">What changed in Splunk between the build of {when(from)} and the one of {when(to)}{changes.steps > 1 ? `, over ${changes.steps} builds` : ""}.</p>
      </div>
      {points.length > 2 && (
        <div className="changes-range">
          <label className="sort">From
            <select value={from} onChange={(e) => setRange(Number(e.target.value), to)}>
              {points.map((p, i) => i > to && <option key={p + i} value={i}>{new Date(p).toLocaleString()}{i === last ? " (oldest kept)" : ""}</option>)}
            </select>
          </label>
          <label className="sort">To
            <select value={to} onChange={(e) => { const t = Number(e.target.value); setRange(Math.max(from, t + 1), t); }}>
              {points.map((p, i) => i < from && <option key={p + i} value={i}>{new Date(p).toLocaleString()}{i === 0 ? " (latest)" : ""}</option>)}
            </select>
          </label>
          <span className="small">
            Compare with{" "}
            <button type="button" className="link-btn" aria-pressed={from === to + 1} onClick={() => setRange(to + 1, to)}>the build before</button>
            {" · "}
            <button type="button" className="link-btn" aria-pressed={from === last} onClick={() => setRange(last, to)}>the oldest kept</button>
          </span>
        </div>
      )}
      {to > 0 && <p className="muted small">Objects added or modified then may have changed or gone since; links open them as they are now.</p>}
      {changes.steps > 1 && <p className="muted small">Over several builds: an object added and removed again in between is left out; a setting changed more than once shows its first value and its last. Up to {builds.length} builds are kept.</p>}
      <div className="tabs topo-tabs changes-tabs print-hide" role="tablist" aria-label="Views" onKeyDown={onTabKeys}>
        {TABS.map(([id, label]) => (
          <button key={id} id={`changes-tab-${id}`} type="button" role="tab" aria-selected={tab === id} aria-controls="changes-panel" tabIndex={tab === id ? 0 : -1} className={tab === id ? "tab active" : "tab"}
            onClick={() => setParams({ tab: id === "objects" ? null : id })}>{label}</button>
        ))}
      </div>
      <div id="changes-panel" role="tabpanel" aria-labelledby={`changes-tab-${tab}`} className="stack">
      {tab === "platform" && <ChangesPlatform catalog={catalog} changes={changes} title={`Between the build of ${when(from)} and the one of ${when(to)}${changes.steps > 1 ? `, over ${changes.steps} builds` : ""}.`} latest={to === 0} />}
      {tab === "schemas" && <ChangesSchemas catalog={catalog} changes={changes} latest={to === 0} />}
      {tab === "objects" && <>
      <div className="tiles" ref={balanceTiles}>
        <div className="tile static"><span className="tile-num">{added.length.toLocaleString()}</span><span className="tile-label">added</span></div>
        <div className="tile static"><span className="tile-num">{modified.length.toLocaleString()}</span><span className="tile-label">modified</span></div>
        <div className="tile static"><span className="tile-num">{removed.length.toLocaleString()}</span><span className="tile-label">removed</span></div>
      </div>
      {caps.length > 0 && (
        <section aria-labelledby="caps-h">
          <h2 id="caps-h">Capabilities <span className="muted">({caps.length})</span></h2>
          <p className="muted small">Granted to or taken from roles (their own, or inherited from a role they import), and capabilities defined or removed.</p>
          <div className="table-wrap">
            <table className="mini-table changes-caps" aria-labelledby="caps-h">
              <thead><tr><th scope="col">Capability</th><th scope="col">Granted to</th><th scope="col">Taken from</th></tr></thead>
              <tbody>
                {caps.map((c) => {
                  const cap = capByName.get(c.capability);
                  const roles = (xs: { role: string; id: string; inherited: boolean; moved?: boolean }[]) => xs.length
                    ? xs.map((x, i) => <span key={x.id + x.inherited}>{i > 0 && ", "}{catalog.byId.has(x.id) ? <Link to={entityPath(x.id)}>{x.role}</Link> : x.role}{x.moved ? <span className="muted small"> (now {x.inherited ? "inherited, was its own" : "its own, was inherited"}: no change in what it can do)</span> : x.inherited && <span className="muted small"> (inherited)</span>}</span>)
                    : <span className="muted">—</span>;
                  return (
                    <tr key={c.capability}>
                      <th scope="row">
                        {cap ? <Link to={entityPath(cap.id)}>{c.capability}</Link> : c.capability}
                        {(cap?.properties as Record<string, unknown> | undefined)?.risk === "high" && <> <span className="badge badge-warn">high risk</span></>}
                        {c.defined && <span className="muted small"> {c.defined === "added" ? "(newly defined)" : "(no longer defined)"}</span>}
                      </th>
                      <td>{roles(c.granted)}</td>
                      <td>{roles(c.revoked)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
      {byType.length > 1 && (
        <section aria-labelledby="by-type-h">
          <h2 id="by-type-h">By type</h2>
          <div className="table-wrap">
            <table className="mini-table changes-by-type" aria-labelledby="by-type-h">
              <thead><tr><th scope="col">Type</th><th scope="col" className="num">Added</th><th scope="col" className="num">Modified</th><th scope="col" className="num">Removed</th></tr></thead>
              <tbody>
                {byType.map((t) => (
                  <tr key={t.type} className={shownType === t.type ? "selected" : ""}>
                    <th scope="row"><button type="button" className="link-btn" aria-pressed={shownType === t.type} onClick={() => setType(shownType === t.type ? "" : t.type)}>{pluralTypeLabel(t.type as Entity["type"])}</button></th>
                    <td className="num">{t.added ? `+${t.added.toLocaleString()}` : <span className="muted">0</span>}</td>
                    <td className="num">{t.modified ? t.modified.toLocaleString() : <span className="muted">0</span>}</td>
                    <td className="num">{t.removed ? `−${t.removed.toLocaleString()}` : <span className="muted">0</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
      {rels && relCounts.length > 0 && (
        <section aria-labelledby="rels-h">
          <h2 id="rels-h">Relationships</h2>
          <p className="muted small">Relationships gained and lost, e.g. a role that can now search an index. Not ad-hoc searches&apos; or field-level ones (field changes are on the <em>Schemas</em> tab). Each build lists up to 500 of each.</p>
          <div className="table-wrap">
            <table className="mini-table changes-by-type" aria-labelledby="rels-h">
              <thead><tr><th scope="col">Relationship</th><th scope="col" className="num">Gained</th><th scope="col" className="num">Lost</th></tr></thead>
              <tbody>
                {relCounts.map(([t, c]) => (
                  <tr key={t}><th scope="row"><code>{t}</code></th>
                    <td className="num">{c.added ? `+${c.added.toLocaleString()}` : <span className="muted">0</span>}</td>
                    <td className="num">{c.removed ? `−${c.removed.toLocaleString()}` : <span className="muted">0</span>}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
          {([["Gained", rels.added], ["Lost", rels.removed]] as const).map(([title, list]) => list.length > 0 && (
            <details key={title} className="rel-changes">
              <summary>{title} <span className="muted">({list.length.toLocaleString()})</span></summary>
              <ul className="plain-list small">
                {list.slice(0, 200).map((l: ChangedLink) => <li key={`${l.from}|${l.type}|${l.to}`}><LinkEnd catalog={catalog} id={l.from} /> <code>{l.type}</code> <LinkEnd catalog={catalog} id={l.to} /></li>)}
              </ul>
              {list.length > 200 && <p className="muted small">The first 200 are shown.</p>}
            </details>
          ))}
        </section>
      )}
      {types.length > 1 && (
        <label className="sort">Type
          <select value={shownType} onChange={(e) => setType(e.target.value)}>
            <option value="">All types</option>
            {byLabel(types, (t) => pluralTypeLabel(t as Entity["type"])).map((t) => <option key={t} value={t}>{pluralTypeLabel(t as Entity["type"])}</option>)}
          </select>
        </label>
      )}

      <section>
        <h2>Modified <span className="muted">({shown.modified.length.toLocaleString()})</span></h2>
        {shown.modified.length === 0 ? <p className="muted">Nothing modified.</p> : (
          <Paged key={`${to}-${from}-${shownType}`} items={shown.modified} render={(e) => {
            const rows = details[e.id] ?? [];
            return (
              <li key={e.id}>
                {rows.length ? (
                  <LazyDetails summary={<>{label(e)}{multi && <StackTag instance={e.entity?.instance ?? e.id.split(":")[0]} />} {changeWords(rows).map((w) => <span key={w} className="badge">{w}</span>)} <span className="muted small">{rows.map((r) => keyLabel(r.key)).slice(0, 4).join(", ")}{rows.length > 4 ? "…" : ""}{changes.partial.has(e.id) ? " · some changes have no details kept" : ""}{changes.readded.has(e.id) ? " · removed and added again" : ""}</span></>}>
                    {() => <ModifiedDetail catalog={catalog} row={e} rows={rows} />}
                  </LazyDetails>
                ) : <>{name(e)} <span className="muted small">({changes.readded.has(e.id) ? "removed and added again" : "details not kept"})</span></>}
              </li>
            );
          }} />
        )}
      </section>

      <section>
        <h2>Added <span className="muted">({shown.added.length.toLocaleString()})</span></h2>
        <DataTable rows={shown.added} rowKey={(e) => e.id} csvName="delvecat-added.csv" limit={100}
          columns={[
            { label: "Object", value: (r) => (r.entity ? r.entity.displayName ?? r.entity.name : r.name ?? ""), render: name },
            { label: "App", value: (r) => r.entity?.app ?? "" },
            { label: "Owner", value: (r) => r.entity?.owner ?? "" },
            ...stackCol,
          ]} />
      </section>

      <section>
        <h2>Removed <span className="muted">({shown.removed.length.toLocaleString()})</span></h2>
        <DataTable rows={shown.removed} rowKey={(r) => r.id} csvName="delvecat-removed.csv" limit={100}
          columns={[
            { label: "Type", value: (r) => typeLabel(r.type as Entity["type"]) },
            { label: "Name", value: (r) => r.name },
            { label: "Id", value: (r) => r.id, render: (r) => <code className="small">{r.id}</code> },
            ...(multi ? [{ label: "Stack", value: (r: { id: string }) => catalog.bundle.instances.find((i) => i.id === r.id.split(":")[0])?.name ?? r.id.split(":")[0] }] : []),
          ]} />
      </section>
      </>}
      </div>
    </div>
  );
}

/** A modified object opened: who owns it and when Splunk last changed it, what depends on
 * it downstream (what the change can affect), then setting by setting. */
function ModifiedDetail({ catalog, row, rows }: { catalog: Catalog; row: ChangedRow; rows: DiffRow[] }) {
  const e = row.entity;
  const affected = e ? impact(catalog, e.id, 3) : [];
  const byType = new Map<string, number>();
  for (const x of affected) byType.set(x.type, (byType.get(x.type) ?? 0) + 1);
  return (
    <>
      {e && (
        <p className="small">
          <Link to={entityPath(e.id)}>Open {e.displayName ?? e.name}</Link>
          {e.owner ? <> · owner <strong>{e.owner}</strong></> : null}
          {e.updatedAt ? <> · last changed in Splunk {new Date(e.updatedAt).toLocaleString()}</> : <span className="muted"> · Splunk does not say when it changed</span>}
        </p>
      )}
      {e && (
        <p className="small">
          {affected.length
            ? <>Can affect {affected.length.toLocaleString()} object{affected.length === 1 ? "" : "s"} downstream: {[...byType].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([t, n]) => `${n} ${n === 1 ? typeLabel(t as Entity["type"]).toLowerCase() : pluralTypeLabel(t as Entity["type"]).toLowerCase()}`).join(", ")} (<Link to={`${entityPath(e.id)}?tab=lineage`}>lineage</Link>)</>
            : <span className="muted">Nothing downstream depends on it.</span>}
        </p>
      )}
      <DiffTable rows={rows} />
    </>
  );
}

/** One end of a changed relationship: a link to the object, or its id when it is gone. */
function LinkEnd({ catalog, id }: { catalog: Catalog; id: string }) {
  const e = catalog.byId.get(id);
  return e ? <><Link to={entityPath(id)}>{e.displayName ?? e.name}</Link>{catalog.bundle.instances.length > 1 && <StackTag instance={e.instance} />}</> : <span className="muted">{id}</span>;
}
