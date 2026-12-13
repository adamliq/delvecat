import { Fragment, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Entity, EntityType } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { DataTable } from "../components/DataTable";
import { StackTag } from "../components/StackTag";
import { FindBox } from "../components/bloom/FindBox";
import { useUrlState } from "../lib/urlState";
import { onTabKeys } from "../lib/tabKeys";
import { useSliced } from "../lib/sliced";
import { entityPath } from "../lib/routes";
import { typeLabel, pluralTypeLabel } from "../lib/labels";
import { objectModel } from "../lib/objectGraph";
import {
  BUSY_LINKS, CHAINS, LOOP_KIND, commonGround, findIslands, findLoops, followChains, nearDuplicates, rankedTypes, reliance, topRelied,
  type Loop, type LoopKind,
} from "../lib/graphAnalysis";

type View = "loops" | "relied" | "islands" | "duplicates" | "common" | "chains";
const VIEWS: [View, string][] = [
  ["loops", "Loops"], ["relied", "Most relied on"], ["duplicates", "Near-duplicate searches"],
  ["common", "What two share"], ["chains", "Chains"], ["islands", "Islands"],
];

const graphLink = (id: string) => `/graph?start=${encodeURIComponent(id)}`;
const tn = (t: string) => typeLabel(t as EntityType);

function Obj({ e, type = true }: { e: Entity; type?: boolean }) {
  return (
    <span>
      <Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link>
      {type && <span className="muted small"> {tn(e.type)}</span>}
      <StackTag instance={e.instance} />
    </span>
  );
}

function Working({ what }: { what: string }) {
  return <p className="muted" role="status">Working out {what}…</p>;
}

const TONE_ICON = { critical: "✕", warning: "!", info: "i" } as const;
const TONE_CLASS = { critical: "status-critical", warning: "status-warning", info: "status-unknown" } as const;

function KindLabel({ kind }: { kind: LoopKind }) {
  const k = LOOP_KIND[kind];
  return <span className={`status-label ${TONE_CLASS[k.tone]}`}><span aria-hidden="true">{TONE_ICON[k.tone]} </span>{k.label}</span>;
}

function Chain({ items, ring }: { items: Entity[]; ring?: boolean }) {
  return (
    <span className="dep-chain">
      {items.map((e, i) => <Fragment key={e.id + i}>{i > 0 && <span className="muted" aria-label="then"> → </span>}<Obj e={e} type={false} /></Fragment>)}
      {ring && items.length > 1 && <><span className="muted" aria-label="then"> → </span><span className="muted">{items[0].displayName ?? items[0].name}</span></>}
    </span>
  );
}

function LoopsView() {
  const { catalog } = useCatalog();
  const loops = useSliced(() => findLoops(catalog), [catalog]);
  const [showInfo, setShowInfo] = useState(false);
  if (!loops) return <Working what="loops" />;
  const counts = new Map<LoopKind, number>();
  for (const l of loops) counts.set(l.kind, (counts.get(l.kind) ?? 0) + 1);
  const shown = showInfo ? loops : loops.filter((l) => LOOP_KIND[l.kind].tone !== "info");
  const info = loops.length - loops.filter((l) => LOOP_KIND[l.kind].tone !== "info").length;
  return (
    <section>
      <h2 className="visually-hidden">Loops</h2>
      <p className="small muted">
        Objects that depend on each other in a circle, found over every dependency (what searches read, use and write; what feeds what) and role inheritance.
        Drilldowns between dashboards are left out: they are a way to move, not a dependency.
      </p>
      {!loops.length ? <p className="notice">No loops: nothing depends on itself, directly or round a circle.</p> : (
        <>
          <ul className="plain-list dep-kinds">
            {(Object.keys(LOOP_KIND) as LoopKind[]).filter((k) => counts.get(k)).map((k) => (
              <li key={k}><KindLabel kind={k} /> <strong>{counts.get(k)}</strong> <span className="small muted">{LOOP_KIND[k].about}</span></li>
            ))}
          </ul>
          {info > 0 && (
            <p className="small">
              <label><input type="checkbox" checked={showInfo} onChange={(e) => setShowInfo(e.target.checked)} /> Show the {info} search{info === 1 ? "" : "es"} that read what {info === 1 ? "it writes" : "they write"} (usually on purpose)</label>
            </p>
          )}
          {shown.length > 0 && (
            <DataTable
              label="Loops"
              csvName="delvecat-loops"
              className="mini-table"
              rows={shown}
              rowKey={(l: Loop) => l.members.map((e) => e.id).join("|")}
              limit={100}
              columns={[
                { label: "Kind", value: (l) => LOOP_KIND[l.kind].label, render: (l) => <KindLabel kind={l.kind} /> },
                { label: "Objects", value: (l) => l.size },
                { label: "The loop", noSort: true, value: (l) => l.members.map((e) => e.name).join(" → "),
                  render: (l) => <>{l.size === 1 ? <><Obj e={l.members[0]} /> <span className="muted small">refers to itself</span></> : <Chain items={l.members.slice(0, 12)} ring={l.members.length <= 12} />}
                    {l.members.length > 12 && <span className="muted small"> and {l.size - 12} more</span>}</> },
                { label: "", noSort: true, value: () => "", render: (l) => <Link className="small" to={graphLink(l.members[0].id)}>In the graph</Link> },
              ]}
            />
          )}
        </>
      )}
    </section>
  );
}

function ReliedView() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const r = useSliced(() => reliance(catalog), [catalog]);
  const types = useMemo(() => (r ? rankedTypes(catalog, r.graph) : []), [catalog, r]);
  const type = types.some(([t]) => t === params.get("type")) ? params.get("type")! : "";
  const rows = useMemo(() => (r ? topRelied(catalog, r, type, 100) : []), [catalog, r, type]);
  if (!r) return <Working what="what the most depends on" />;
  return (
    <section>
      <h2 className="visually-hidden">Most relied on</h2>
      <p className="small muted">
        The objects most depended on, directly or through others: change or lose one, and much stops working. <em>Weight</em> is PageRank over the
        dependencies: an object relied on by objects that are themselves relied on weighs more. <em>On the way</em> is how often it lies on the shortest
        chain between two other objects (betweenness, {r.exact ? "from every object" : `estimated from ${r.samples.toLocaleString()} starting objects`}): a high one is a single point every chain passes.
        Both as a share of the highest listed.
      </p>
      <div className="filters sched-pick">
        <label>Type{" "}
          <select value={type} onChange={(e) => update({ type: e.target.value || null })}>
            <option value="">All types</option>
            {types.map(([t, n]) => <option key={t} value={t}>{pluralTypeLabel(t as EntityType)} ({n.toLocaleString()})</option>)}
          </select>
        </label>
      </div>
      <DataTable
        label="Most relied on"
        csvName="delvecat-most-relied-on"
        className="mini-table"
        rows={rows}
        rowKey={(x) => x.entity.id}
        limit={50}
        columns={[
          { label: "Object", value: (x) => x.entity.name, render: (x) => <Obj e={x.entity} /> },
          { label: "Weight", className: "num", value: (x) => x.rank, render: (x) => <span title="PageRank, as a share of the highest listed">{x.rank}</span> },
          { label: "On the way", className: "num", value: (x) => x.between, render: (x) => <span title="Betweenness, as a share of the highest listed">{x.between}</span> },
          { label: "Depend on it directly", className: "num", value: (x) => x.dependents, render: (x) => x.dependents.toLocaleString() },
          { label: "It depends on", className: "num", value: (x) => x.dependsOn, render: (x) => x.dependsOn.toLocaleString() },
        ]}
      />
    </section>
  );
}

function IslandsView() {
  const { catalog } = useCatalog();
  const r = useSliced(() => findIslands(catalog), [catalog]);
  if (!r) return <Working what="islands" />;
  return (
    <section>
      <h2 className="visually-hidden">Islands</h2>
      <p className="small muted">
        Groups of objects linked to each other by dependencies but to no index, input, sourcetype or host: knowledge objects, searches and dashboards
        that only refer to each other. Some are fine (a lookup a search keeps up to date); others are left over from apps no longer used, or point at
        data under a name the build could not match.
      </p>
      <p className="small">
        {r.groups.toLocaleString()} connected group{r.groups === 1 ? "" : "s"}; the largest has {r.largest.toLocaleString()} objects.{" "}
        {r.islands.length.toLocaleString()} island{r.islands.length === 1 ? "" : "s"} without indexed data, and {r.unlinked.toLocaleString()} object{r.unlinked === 1 ? "" : "s"} with no dependency at all.
      </p>
      {r.islands.length > 0 && (
        <DataTable
          label="Islands"
          csvName="delvecat-islands"
          className="mini-table"
          rows={r.islands}
          rowKey={(x) => x.members[0].id}
          limit={50}
          columns={[
            { label: "Objects", className: "num", value: (x) => x.size },
            { label: "Of type", value: (x) => x.types.map(([t, n]) => `${n} ${tn(t)}`).join(", "), render: (x) => <span className="small">{x.types.map(([t, n]) => `${n} ${n === 1 ? tn(t) : pluralTypeLabel(t as EntityType)}`).join(", ")}</span> },
            { label: "Some of them", noSort: true, value: (x) => x.members.map((e) => e.name).join("; "),
              render: (x) => <span className="small">{x.members.slice(0, 4).map((e, i) => <Fragment key={e.id}>{i > 0 && ", "}<Obj e={e} type={false} /></Fragment>)}{x.size > 4 && <span className="muted"> and {x.size - 4} more</span>}</span> },
            { label: "", noSort: true, value: () => "", render: (x) => <Link className="small" to={graphLink(x.members[0].id)}>In the graph</Link> },
          ]}
        />
      )}
    </section>
  );
}

function DuplicatesView() {
  const { catalog } = useCatalog();
  const groups = useSliced(() => nearDuplicates(catalog), [catalog]);
  if (!groups) return <Working what="near-duplicate searches" />;
  const identical = groups.filter((g) => g.identical).length;
  return (
    <section>
      <h2 className="visually-hidden">Near-duplicate searches</h2>
      <p className="small muted">
        Saved searches and detections on the same stack whose SPL is at least 80% alike (the same words in the same order, spacing and case aside):
        candidates to merge, or copies where a fix reached one and not the other. The same search on two stacks is on the Stacks page.
      </p>
      {!groups.length ? <p className="notice">No two searches on one stack are that alike.</p> : (
        <>
          <p className="small">{groups.length.toLocaleString()} group{groups.length === 1 ? "" : "s"}, {identical.toLocaleString()} of them with the very same SPL.</p>
          <DataTable
            label="Near-duplicate searches"
            csvName="delvecat-near-duplicate-searches"
            className="mini-table"
            rows={groups}
            rowKey={(g) => g.members.map((e) => e.id).join("|")}
            limit={50}
            columns={[
              { label: "Alike", className: "num", value: (g) => g.similarity, render: (g) => g.identical ? <strong>Same SPL</strong> : `${Math.floor(g.similarity * 100)}%` },
              { label: "Searches", noSort: true, value: (g) => g.members.map((e) => `${e.name} (${e.app ?? ""})`).join("; "),
                render: (g) => (
                  <ul className="plain-list small">
                    {g.members.map((e) => <li key={e.id}><Obj e={e} type={false} /> <span className="muted">{e.app}{e.disabled ? ", disabled" : ""}</span></li>)}
                  </ul>
                ) },
              { label: "Count", className: "num", value: (g) => g.members.length },
            ]}
          />
        </>
      )}
    </section>
  );
}

function Picker({ label, value, onPick }: { label: string; value?: Entity; onPick: (e: Entity) => void }) {
  const { catalog } = useCatalog();
  const model = useMemo(() => objectModel(catalog), [catalog]);
  const [q, setQ] = useState("");
  const matches = useMemo(() => model.startable(catalog, q), [model, catalog, q]);
  return (
    <div className="dep-pick">
      <span className="small"><strong>{label}</strong>{value ? <>: <Obj e={value} /></> : <span className="muted">: none picked</span>}</span>
      <FindBox value={q} onChange={setQ} matches={matches} placeholder="Find an object…" label={`${label}: find an object`} listLabel="Objects"
        onPick={(m) => { setQ(""); onPick(m); }} render={(m) => <>{m.displayName ?? m.name} <span className="muted small">{tn(m.type)}</span></>} />
    </div>
  );
}

function SharedTable({ label, rows, a, b }: { label: string; rows: ReturnType<typeof commonGround>["up"]; a: Entity; b: Entity }) {
  return (
    <DataTable
      label={label}
      csvName={`delvecat-${label.toLowerCase().replace(/\W+/g, "-")}`}
      className="mini-table"
      rows={rows}
      rowKey={(x) => x.entity.id}
      count={false}
      limit={50}
      columns={[
        { label: "Object", value: (x) => x.entity.name, render: (x) => <><Obj e={x.entity} />{x.busy && <span className="muted small" title={`Over ${BUSY_LINKS.toLocaleString()} links: not gone through`}> (busy)</span>}</> },
        { label: `Links from ${a.displayName ?? a.name}`, className: "num", value: (x) => x.a },
        { label: `Links from ${b.displayName ?? b.name}`, className: "num", value: (x) => x.b },
      ]}
    />
  );
}

function CommonView() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const a = catalog.byId.get(params.get("a") ?? "");
  const b = catalog.byId.get(params.get("b") ?? "");
  const busyToo = params.get("busy") === "1";
  const r = useMemo(() => (a && b ? commonGround(catalog, a.id, b.id, 6, busyToo ? Infinity : BUSY_LINKS) : undefined), [catalog, a, b, busyToo]);
  return (
    <section>
      <h2 className="visually-hidden">What two share</h2>
      <p className="small muted">
        Pick two objects (two detections that stopped firing, two dashboards that show different numbers) to see what both depend on, and what
        depends on both, nearest first, within six links. A shared macro, lookup or index is often the cause of a problem both have.
      </p>
      <div className="dep-pickers">
        <Picker label="First" value={a} onPick={(e) => update({ a: e.id })} />
        <Picker label="Second" value={b} onPick={(e) => update({ b: e.id })} />
      </div>
      {a && b && a.id === b.id && <p className="notice">Pick two different objects.</p>}
      {r && a && b && a.id !== b.id && (
        <>
          {r.busy.length > 0 && !busyToo && (
            <p className="small muted">
              Not gone through {r.busy.length === 1 ? "one busy object" : `${r.busy.length} busy objects`} (over {BUSY_LINKS.toLocaleString()} links each, such as{" "}
              {r.busy.slice(0, 2).map((e) => e.displayName ?? e.name).join(" and ")}): they are listed if both reach them, but what lies beyond them is shared by almost everything.{" "}
              <button type="button" className="link-btn" onClick={() => update({ busy: "1" })}>Go through them</button>
            </p>
          )}
          <h3>Both depend on {r.up.length ? <span className="muted">({r.up.length}{r.up.length === 200 ? "+" : ""})</span> : null}</h3>
          {r.up.length ? <SharedTable label="Both depend on" rows={r.up} a={a} b={b} /> : <p className="muted small">Nothing within six links.</p>}
          <h3>Depend on both {r.down.length ? <span className="muted">({r.down.length}{r.down.length === 200 ? "+" : ""})</span> : null}</h3>
          {r.down.length ? <SharedTable label="Depend on both" rows={r.down} a={a} b={b} /> : <p className="muted small">Nothing within six links.</p>}
          <p className="small"><Link to={`/graph?start=${encodeURIComponent(a.id)}`}>See how they are connected in the object graph</Link> <span className="muted">(select one, then “How is it connected to…”)</span></p>
        </>
      )}
    </section>
  );
}

function ChainsView() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const t = CHAINS.find((x) => x.id === params.get("chain")) ?? CHAINS[0];
  const rows = useSliced(() => followChains(catalog, t), [catalog, t]);
  const reached = rows?.filter((r) => r.ends > 0).length ?? 0;
  return (
    <section>
      <h2 className="visually-hidden">Chains</h2>
      <p className="small muted">Chains of a given shape, followed along dependencies through the kinds of object allowed on the way: where each starts, whether it gets to the end, and one way it does.</p>
      <div className="filters sched-pick">
        <label>Chain{" "}
          <select value={t.id} onChange={(e) => update({ chain: e.target.value === CHAINS[0].id ? null : e.target.value })}>
            {CHAINS.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
          </select>
        </label>
      </div>
      <p className="small">
        {t.about}{" "}
        <span className="muted">From {t.from.map((x) => pluralTypeLabel(x as EntityType)).join(" or ")}, through {t.via.map((x) => pluralTypeLabel(x as EntityType).toLowerCase()).join(", ")}, to {t.to.map((x) => pluralTypeLabel(x as EntityType).toLowerCase()).join(" or ")}.</span>
      </p>
      {!rows ? <Working what="the chains" /> : !rows.length ? <p className="muted">There is nothing for this chain to start from.</p> : (
        <>
          <p className="small"><strong>{reached.toLocaleString()}</strong> of {rows.length.toLocaleString()} get to the end; those that do not are listed first.</p>
          <DataTable
            label={t.label}
            csvName={`delvecat-chains-${t.id}`}
            className="mini-table"
            rows={rows}
            rowKey={(r) => r.start.id}
            limit={50}
            columns={[
              { label: "Starts at", value: (r) => r.start.name, render: (r) => <Obj e={r.start} type={false} /> },
              { label: "Ends reached", className: "num", value: (r) => r.ends, render: (r) => r.ends ? `${r.ends}${r.capped ? "+" : ""}` : <span className="status-label status-warning"><span aria-hidden="true">! </span>None{r.capped ? " found" : ""}</span> },
              { label: "One way", noSort: true, value: (r) => r.example?.map((e) => e.name).join(" → ") ?? "", render: (r) => r.example ? <span className="small"><Chain items={r.example.slice(1)} /></span> : <span className="muted cell-empty">—</span> },
            ]}
          />
        </>
      )}
    </section>
  );
}

/** How objects depend on each other across the whole catalog: loops, what the most relies on,
 * near-duplicates, what two objects share, chains of a given shape and islands. */
export function DependenciesPage() {
  const [params, update] = useUrlState();
  const view = (VIEWS.find(([v]) => v === params.get("view"))?.[0] ?? "loops") as View;
  const panel: Record<View, () => ReactNode> = {
    loops: () => <LoopsView />, relied: () => <ReliedView />, islands: () => <IslandsView />,
    duplicates: () => <DuplicatesView />, common: () => <CommonView />, chains: () => <ChainsView />,
  };
  return (
    <div className="stack dep-page">
      <div>
        <h1>Dependency analysis</h1>
        <p className="lede">How objects depend on each other across the whole catalog: loops, what the most relies on, searches that are near copies, what two objects share, chains that stop short, and groups cut off from data.</p>
      </div>
      <div className="tabs topo-tabs" role="tablist" aria-label="Analyses" onKeyDown={onTabKeys}>
        {VIEWS.map(([id, label]) => (
          <button key={id} id={`dep-tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls="dep-panel" tabIndex={view === id ? 0 : -1}
            className={view === id ? "tab active" : "tab"} onClick={() => update({ view: id === "loops" ? null : id })}>{label}</button>
        ))}
      </div>
      <div id="dep-panel" role="tabpanel" aria-labelledby={`dep-tab-${view}`}>{panel[view]()}</div>
    </div>
  );
}
