import { createContext, Fragment, useContext, useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { byLabel } from "../lib/alpha";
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
  BUSY_LINKS, CHAINS, LOOP_KIND, commonGroundSteps, findIslands, findLoops, followChains, nearDuplicates, reliance, topRelied,
  type Loop, type LoopKind, type Shared,
} from "../lib/graphAnalysis";
import "./DependenciesPage.css";

type View = "loops" | "relied" | "islands" | "duplicates" | "common" | "chains";
const VIEWS: [View, string][] = [
  ["loops", "Loops"], ["relied", "Most relied on"], ["duplicates", "Near-duplicate searches"],
  ["common", "What two share"], ["chains", "Chains"], ["islands", "Islands"],
];

const graphLink = (id: string) => `/graph?start=${encodeURIComponent(id)}`;
const tn = (t: string) => typeLabel(t as EntityType);

const nameOf = (e: Entity) => e.displayName ?? e.name;

function Obj({ e, type = true, stack = true }: { e: Entity; type?: boolean; stack?: boolean }) {
  return (
    <span>
      <Link to={entityPath(e.id)}>{nameOf(e)}</Link>
      {type && <span className="muted small"> {tn(e.type)}</span>}
      {stack && <StackTag instance={e.instance} />}
    </span>
  );
}

/** The page's one live status, outside the tab panel so it stays in place when the tab
 * changes: each view puts its text there, and a screen reader hears "Working out…" and then
 * the answer, on a first visit or a later one. */
const StatusContext = createContext<(text: string) => void>(() => undefined);

/** Each view: its hidden heading, and its text in the page's status. */
function ViewBody({ title, status, children }: { title: string; status: string; children?: ReactNode }) {
  const say = useContext(StatusContext);
  useEffect(() => { say(status); }, [say, status]);
  return (
    <section>
      <h2 className="visually-hidden">{title}</h2>
      {children}
    </section>
  );
}

function Working({ what }: { what: string }) {
  return <p className="muted" aria-hidden="true">Working out {what}…</p>;
}

/** A link to the object in the graph, named for it (there is one in every row). */
function GraphLink({ e }: { e: Entity }) {
  return <Link className="small nowrap" to={graphLink(e.id)}>In the graph<span className="visually-hidden">: {nameOf(e)}</span></Link>;
}

const TONE_ICON = { critical: "✕", warning: "!", info: "" } as const;
const TONE_CLASS = { critical: "status-critical", warning: "status-warning", info: "status-unknown" } as const;

function KindLabel({ kind }: { kind: LoopKind }) {
  const k = LOOP_KIND[kind];
  const icon = TONE_ICON[k.tone];
  return <span className={`status-label ${TONE_CLASS[k.tone]}`}>{icon && <span aria-hidden="true">{icon} </span>}{k.label}</span>;
}

/** The stacks of some objects, each once, in order. */
const stacksOf = (es: Entity[]) => [...new Set(es.map((e) => e.instance))];

/** An arrow seen, "then" heard. */
const Then = () => <><span className="muted" aria-hidden="true"> → </span><span className="visually-hidden"> then </span></>;

function Chain({ items, ring }: { items: Entity[]; ring?: boolean }) {
  // A chain across stacks (notable on acme, then on acme-cloud) says where each step is: a
  // member on another stack than the first, or whose name comes twice, carries its stack.
  const seen = new Set<string>(), twice = new Set<string>();
  for (const e of items) (seen.has(nameOf(e)) ? twice : seen).add(nameOf(e));
  const tagged = (e: Entity) => twice.has(nameOf(e)) || e.instance !== items[0]?.instance;
  return (
    <span className="dep-chain">
      {items.map((e, i) => <Fragment key={e.id + i}>{i > 0 && <Then />}<Obj e={e} type={false} stack={tagged(e)} /></Fragment>)}
      {ring && items.length > 1 && <><Then /><span className="muted">{nameOf(items[0])}</span></>}
    </span>
  );
}

function LoopsView() {
  const { catalog } = useCatalog();
  const loops = useSliced(() => findLoops(catalog), [catalog]);
  const [params, update] = useUrlState();
  const showInfo = params.get("info") === "1";
  if (!loops) return <ViewBody title="Loops" status="Working out loops…"><Working what="loops" /></ViewBody>;
  const counts = new Map<LoopKind, number>();
  for (const l of loops) counts.set(l.kind, (counts.get(l.kind) ?? 0) + 1);
  const shown = showInfo ? loops : loops.filter((l) => LOOP_KIND[l.kind].tone !== "info");
  const info = loops.length - loops.filter((l) => LOOP_KIND[l.kind].tone !== "info").length;
  const toFix = loops.length - info;
  return (
    <ViewBody title="Loops" status={`${toFix.toLocaleString()} loop${toFix === 1 ? "" : "s"} to look at${info ? `, ${info.toLocaleString()} more that are usually on purpose` : ""}.`}>
      <p className="small muted">
        Objects that depend on each other in a circle, found over every dependency (what searches read, use and write; what feeds what) and role inheritance.
        Drilldowns between dashboards are left out: they are a way to move, not a dependency.
      </p>
      {!loops.length ? <p className="notice">No loops: nothing depends on itself, directly or round a circle.</p> : (
        <>
          {!toFix && <p className="small"><strong>No loops to fix.</strong></p>}
          {toFix > 0 && <ul className="plain-list dep-kinds">
            {(Object.keys(LOOP_KIND) as LoopKind[]).filter((k) => counts.get(k)).map((k) => (
              <li key={k}><KindLabel kind={k} /> <strong>{counts.get(k)}</strong> <span className="small muted">{LOOP_KIND[k].about}</span></li>
            ))}
          </ul>}
          {info > 0 && (
            <p className="small">
              <label><input type="checkbox" checked={showInfo} onChange={(e) => update({ info: e.target.checked ? "1" : null })} /> Show the {info} search{info === 1 ? "" : "es"} that read what {info === 1 ? "it writes" : "they write"} (usually a tracker kept up to date on purpose)</label>
            </p>
          )}
          {shown.length > 0 && (
            <DataTable
              label="Loops"
              csvName="delvecat-loops"
              className="mini-table dep-loops"
              rows={shown}
              rowKey={(l: Loop) => l.members.map((e) => e.id).join("|")}
              limit={100}
              columns={[
                // One kind listed: the list above says it, every row need not.
                ...(new Set(shown.map((l) => l.kind)).size > 1 ? [{ label: "Kind", className: "nowrap", value: (l: Loop) => LOOP_KIND[l.kind].label, render: (l: Loop) => <KindLabel kind={l.kind} /> }] : []),
                { label: "Size", className: "num", value: (l) => l.size },
                { label: "The loop", noSort: true, value: (l) => l.members.map((e) => e.name).join(" → "),
                  render: (l) => <>{l.size === 1 ? <><Obj e={l.members[0]} stack={false} /> <span className="muted small">refers to itself</span></> : <Chain items={l.members.slice(0, 12)} ring={l.members.length <= 12} />}
                    {l.members.length > 12 && <span className="muted small"> and {l.size - 12} more</span>}</> },
                // A loop can span stacks: each of them.
                { label: "Stack", value: (l) => stacksOf(l.members).join(" "), render: (l) => <>{stacksOf(l.members).map((s) => <StackTag key={s} instance={s} />)}</> },
                { label: "Graph", noSort: true, noCsv: true, value: () => "", render: (l) => <GraphLink e={l.members[0]} /> },
              ]}
            />
          )}
        </>
      )}
    </ViewBody>
  );
}

/** A share of the highest listed, as a short bar with its number. */
function Share({ n }: { n: number }) {
  return <span className="dep-share"><span className="dep-share-bar" aria-hidden="true"><span style={{ width: `${n}%` }} /></span><span className="dep-share-n">{n}%</span></span>;
}

function ReliedView() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const r = useSliced(() => reliance(catalog), [catalog]);
  const types = r?.types ?? [];
  const type = types.some(([t]) => t === params.get("type")) ? params.get("type")! : "";
  const rows = useMemo(() => (r ? topRelied(catalog, r, type, 100) : []), [catalog, r, type]);
  if (!r) return <ViewBody title="Most relied on" status="Working out what is most relied on…"><Working what="what is most relied on" /></ViewBody>;
  return (
    <ViewBody title="Most relied on" status={`The ${rows.length} most relied on${type ? ` ${pluralTypeLabel(type as EntityType).toLowerCase()}` : ""}, highest first.`}>
      <div className="dep-select">
        <label>Type{" "}
          <select value={type} onChange={(e) => update({ type: e.target.value || null })}>
            <option value="">All types</option>
            {byLabel(types, ([t]) => pluralTypeLabel(t as EntityType)).map(([t, n]) => <option key={t} value={t}>{pluralTypeLabel(t as EntityType)} ({n.toLocaleString()})</option>)}
          </select>
        </label>
      </div>
      <p className="small muted">The objects most depended on, directly or through others: change or lose one, and much stops working.</p>
      <details className="small muted dep-about">
        <summary>How this is worked out</summary>
        <p>
          <em>Weight</em> is PageRank over the dependencies: an object relied on by objects that are themselves relied on weighs more. <em>On the way</em> is
          how often it lies on the shortest chain between two other objects (betweenness, {r.exact ? "from every object" : `estimated from ${r.samples.toLocaleString()} starting objects`}):
          a high one is a single point every chain passes. Both as a share of the highest listed. The same object on mirrored stacks is listed once per stack:
          pick a stack at the top of the page to see one.
        </p>
      </details>
      <DataTable
        label="Most relied on: top 100"
        csvName="delvecat-most-relied-on"
        className="mini-table dep-relied"
        rows={rows}
        rowKey={(x) => x.entity.id}
        limit={50}
        columns={[
          { label: "Object", value: (x) => x.entity.name, render: (x) => <Obj e={x.entity} /> },
          { label: "Weight", className: "num", title: "PageRank, as a share of the highest listed", value: (x) => x.rank, render: (x) => <Share n={x.rank} /> },
          { label: "On the way", className: "num", title: "Betweenness, as a share of the highest listed", value: (x) => x.between, render: (x) => <Share n={x.between} /> },
          { label: "Direct dependents", className: "num", value: (x) => x.dependents, render: (x) => x.dependents.toLocaleString() },
          { label: "Depends on", className: "num", value: (x) => x.dependsOn, render: (x) => x.dependsOn.toLocaleString() },
        ]}
      />
    </ViewBody>
  );
}

function IslandsView() {
  const { catalog } = useCatalog();
  const r = useSliced(() => findIslands(catalog), [catalog]);
  if (!r) return <ViewBody title="Islands" status="Working out islands…"><Working what="islands" /></ViewBody>;
  const n = r.islands.length;
  return (
    <ViewBody title="Islands" status={`${n.toLocaleString()} island${n === 1 ? "" : "s"} cut off from data.`}>
      <p className="small muted">
        Groups of objects linked to each other by dependencies but to no index, input, sourcetype or host: knowledge objects, searches and dashboards
        that only refer to each other. Some are fine (a lookup a search keeps up to date); others are left over from apps no longer used, or point at
        data under a name the build could not match.
      </p>
      <p className="small" title={`${r.groups.toLocaleString()} connected groups in all; the largest has ${r.largest.toLocaleString()} objects.`}>
        <strong>{n.toLocaleString()} island{n === 1 ? "" : "s"}</strong> cut off from any index, input, sourcetype or host.{" "}
        {r.unlinked.toLocaleString()} more object{r.unlinked === 1 ? " has" : "s have"} no dependency at all.
      </p>
      {r.islands.length > 0 && (
        <DataTable
          label="Islands"
          csvName="delvecat-islands"
          className="mini-table dep-islands"
          count={false}
          rows={r.islands}
          rowKey={(x) => x.members[0].id}
          limit={50}
          columns={[
            { label: "Objects", className: "num", value: (x) => x.size },
            { label: "Made of", value: (x) => x.types.map(([t, n]) => `${n} ${n === 1 ? tn(t) : pluralTypeLabel(t as EntityType)}`).join(", "), render: (x) => <span className="small">{x.types.map(([t, n]) => `${n} ${n === 1 ? tn(t) : pluralTypeLabel(t as EntityType)}`).join(", ")}</span> },
            { label: "Some of them", noSort: true, value: (x) => x.members.map((e) => e.name).join("; "),
              render: (x) => <span className="small">{x.members.slice(0, 4).map((e, i) => <Fragment key={e.id}>{i > 0 && ", "}<Obj e={e} type={false} stack={false} /></Fragment>)}{x.size > 4 && <span className="muted"> and {x.size - 4} more</span>}</span> },
            { label: "Stack", value: (x) => x.members[0].instance, render: (x) => <StackTag instance={x.members[0].instance} /> },
            { label: "Graph", noSort: true, noCsv: true, value: () => "", render: (x) => <GraphLink e={x.members[0]} /> },
          ]}
        />
      )}
    </ViewBody>
  );
}

function DuplicatesView() {
  const { catalog } = useCatalog();
  const groups = useSliced(() => nearDuplicates(catalog), [catalog]);
  if (!groups) return <ViewBody title="Near-duplicate searches" status="Working out near-duplicate searches…"><Working what="near-duplicate searches" /></ViewBody>;
  const identical = groups.filter((g) => g.identical).length;
  const summary = `${groups.length.toLocaleString()} group${groups.length === 1 ? "" : "s"}, ${identical === groups.length ? (groups.length === 1 ? "with" : "all with") : identical ? `${identical.toLocaleString()} of them with` : "none with"} the very same SPL.`;
  return (
    <ViewBody title="Near-duplicate searches" status={groups.length ? summary : "No near-duplicate searches."}>
      <p className="small muted">
        Saved searches and detections on the same stack whose SPL is at least 80% alike (the same words in the same order, spacing and case aside):
        candidates to merge, or copies where a fix reached one and not the other. The same search on two stacks is on the Stacks page.
      </p>
      {!groups.length ? <p className="notice">No two searches on one stack are that alike.</p> : (
        <>
          <p className="small">{summary}</p>
          <DataTable
            label="Near-duplicate searches"
            csvName="delvecat-near-duplicate-searches"
            count={false}
            className="mini-table"
            rows={groups}
            rowKey={(g) => g.members.map((e) => e.id).join("|")}
            limit={50}
            columns={[
              { label: "Alike", className: "nowrap", value: (g) => g.similarity, csv: (g) => (g.identical ? "Same SPL" : `${Math.floor(g.similarity * 100)}%`), render: (g) => <>{g.identical ? <strong>Same SPL</strong> : `${Math.floor(g.similarity * 100)}%`}{g.members.length > 2 && <span className="muted small"><br />{g.members.length} searches</span>}</> },
              { label: "Searches", noSort: true, value: (g) => g.members.map((e) => `${e.name} (${e.app ?? ""})`).join("; "),
                render: (g) => (
                  <ul className="plain-list small dep-members">
                    {g.members.map((e) => <li key={e.id}><Obj e={e} type={false} stack={false} /> <span className="muted">{e.app ? `· ${e.app} app` : ""}{e.disabled ? ", disabled" : ""}</span></li>)}
                  </ul>
                ) },
              { label: "Stack", value: (g) => g.members[0].instance, render: (g) => <StackTag instance={g.members[0].instance} /> },
            ]}
          />
        </>
      )}
    </ViewBody>
  );
}

function Picker({ label, value, onPick }: { label: string; value?: Entity; onPick: (e: Entity) => void }) {
  const { catalog } = useCatalog();
  const model = useMemo(() => objectModel(catalog), [catalog]);
  const [q, setQ] = useState("");
  // Typing stays quick in a large catalog: the matches follow when there is time.
  const later = useDeferredValue(q);
  const matches = useMemo(() => model.startable(catalog, later), [model, catalog, later]);
  return (
    <div className="dep-pick">
      <span className="small"><strong>{label}</strong>{value ? <>: <Obj e={value} /></> : <span className="muted">: none picked</span>}</span>
      <FindBox value={q} onChange={setQ} matches={matches} pending={q !== later} placeholder="Find an object…" label={`${label}: find an object`} listLabel="Objects"
        onPick={(m) => { setQ(""); onPick(m); }} render={(m) => <>{nameOf(m)} <span className="muted small">{tn(m.type)}</span><StackTag instance={m.instance} /></>} />
    </div>
  );
}

function SharedTable({ label, rows, a, b }: { label: string; rows: Shared[]; a: Entity; b: Entity }) {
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
        { label: "Links from first", title: nameOf(a), className: "num dep-links", value: (x) => x.a },
        { label: "Links from second", title: nameOf(b), className: "num dep-links", value: (x) => x.b },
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
  const r = useSliced(function* () { return a && b ? yield* commonGroundSteps(catalog, a.id, b.id, 6, busyToo ? Infinity : BUSY_LINKS) : undefined; }, [catalog, a, b, busyToo]);
  const working = !!(a && b && a.id !== b.id && !r);
  const apart = !!(a && b && a.instance !== b.instance);
  // "Go through them" goes away when pressed: the focus goes to the results once they are
  // drawn (to the working note meanwhile), not to the page.
  const wantFocus = useRef(false);
  const results = useRef<HTMLDivElement>(null);
  const workingNote = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!wantFocus.current) return;
    if (r) { wantFocus.current = false; results.current?.focus(); } else workingNote.current?.focus();
  }, [r, working]);
  const status = !a && !b ? "" : !a || !b ? `${a ? "First" : "Second"}: ${nameOf((a ?? b)!)}. Pick the ${a ? "second" : "first"} object.` : a.id === b.id ? "Pick two different objects." : !r ? "Working out what they share…"
    : !r.up.length && !r.down.length ? (apart ? "They are on different stacks: they share nothing." : "They share nothing within six links.")
    : `They both depend on ${r.up.length}${r.upMore ? "+" : ""}, and ${r.down.length}${r.downMore ? "+" : ""} depend on both${busyToo ? ", going through busy objects" : ""}.`;
  return (
    <ViewBody title="What two share" status={status}>
      <p className="small muted">
        Pick two objects (two detections that stopped firing, two dashboards that show different numbers) to see what both depend on, and what
        depends on both, nearest first, within six links. A shared macro, lookup or index is often the cause of a problem both have.
      </p>
      <div className="dep-pickers">
        <Picker label="First" value={a} onPick={(e) => update({ a: e.id })} />
        <Picker label="Second" value={b} onPick={(e) => update({ b: e.id })} />
      </div>
      {a && b && a.id === b.id && <p className="notice">Pick two different objects.</p>}
      {working && <div ref={workingNote} tabIndex={-1} className="dep-focus"><Working what="what they share" /></div>}
      {r && a && b && a.id !== b.id && (
        <div ref={results} tabIndex={-1} className="dep-focus">
          {r.busy.length > 0 && !busyToo && (
            <p className="small muted">
              Not gone through {r.busy.length === 1 ? "one busy object" : `${r.busy.length} busy objects`} (over {BUSY_LINKS.toLocaleString()} links each, such as{" "}
              {r.busy.slice(0, 2).map((e) => e.displayName ?? e.name).join(" and ")}): they are listed if both reach them, but what lies beyond them is shared by almost everything.{" "}
              <button type="button" className="link-btn" onClick={() => { wantFocus.current = true; update({ busy: "1" }); }}>Go through them</button>
            </p>
          )}
          {!r.up.length && !r.down.length ? <p className="muted small">{apart ? "These two are on different stacks, so they share nothing." : "They share nothing within six links."}</p> : (
            <>
              <h3>Both depend on {r.up.length ? <span className="muted">({r.up.length}{r.upMore ? "+" : ""})</span> : null}</h3>
              {r.up.length ? <SharedTable label="Both depend on" rows={r.up} a={a} b={b} /> : <p className="muted small">Nothing within six links.</p>}
              <h3>Depend on both {r.down.length ? <span className="muted">({r.down.length}{r.downMore ? "+" : ""})</span> : null}</h3>
              {r.down.length ? <SharedTable label="Depend on both" rows={r.down} a={a} b={b} /> : <p className="muted small">Nothing within six links.</p>}
            </>
          )}
          {/* On different stacks the link is offered only when they do share something. */}
          {(!apart || r.up.length > 0 || r.down.length > 0) && <p className="small"><Link to={`/graph?start=${encodeURIComponent(a.id)}`}>See how they are connected in the object graph</Link> <span className="muted">(select it, then “How is it connected to…”)</span></p>}
        </div>
      )}
    </ViewBody>
  );
}

function ChainsView() {
  const { catalog } = useCatalog();
  const [params, update] = useUrlState();
  const t = CHAINS.find((x) => x.id === params.get("chain")) ?? CHAINS[0];
  const rows = useSliced(() => followChains(catalog, t), [catalog, t]);
  const reached = rows?.filter((r) => r.ends > 0).length ?? 0;
  const short = (rows?.length ?? 0) - reached;
  // Internal indexes (_audit, _internal…) reach no detection by design: after the others.
  const ordered = useMemo(() => {
    if (!rows) return [];
    const inner = (r: { ends: number; start: Entity }) => !r.ends && r.start.type === "index" && r.start.name.startsWith("_");
    return [...rows.filter((r) => !r.ends && !inner(r)), ...rows.filter(inner), ...rows.filter((r) => r.ends > 0)];
  }, [rows]);
  // Lower case, except initials (KV).
  const lower = (x: string) => pluralTypeLabel(x as EntityType).split(" ").map((w) => (/^[A-Z]{2}/.test(w) ? w : w.toLowerCase())).join(" ");
  const toWhat = t.to.map(lower).join(" or ");
  return (
    <ViewBody title="Chains" status={!rows ? "Working out the chains…" : short ? `${short.toLocaleString()} of ${rows.length.toLocaleString()} reach no ${toWhat}.` : `All ${rows.length.toLocaleString()} reach ${toWhat}.`}>
      <div className="dep-select">
        <label>Chain{" "}
          <select value={t.id} onChange={(e) => update({ chain: e.target.value === CHAINS[0].id ? null : e.target.value })}>
            {CHAINS.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
          </select>
        </label>
      </div>
      <p className="small">
        {t.about}{" "}
        <span className="muted">From {t.from.map(lower).join(" or ")}, through {t.via.filter((x) => !t.from.includes(x)).map(lower).join(", ")}, to {t.to.map(lower).join(" or ")}.</span>
      </p>
      {!rows ? <Working what="the chains" /> : !rows.length ? <p className="muted">There is nothing for this chain to start from.</p> : (
        <>
          <p className="small">{short ? <><strong className="dep-short">{short.toLocaleString()}</strong> of {rows.length.toLocaleString()} reach no {toWhat}; listed first.</> : <>All {rows.length.toLocaleString()} reach {toWhat}.</>}</p>
          <DataTable
            label={t.label}
            csvName={`delvecat-chains-${t.id}`}
            className="mini-table dep-chains"
            count={false}
            rows={ordered}
            rowKey={(r) => r.start.id}
            limit={50}
            columns={[
              { label: "Starts at", value: (r) => r.start.name, render: (r) => <Obj e={r.start} type={false} /> },
              { label: "Ends reached", className: "num", value: (r) => r.ends, render: (r) => r.ends ? `${r.ends}${r.capped ? "+" : ""}` : <span className="muted">None{r.capped ? " found" : ""}</span> },
              { label: "One way", noSort: true, value: (r) => r.example?.map((e) => e.name).join(" → ") ?? "", render: (r) => r.example ? <span className="small"><Chain items={r.example.slice(1)} /></span> : <span className="muted cell-empty"><span aria-hidden="true">—</span><span className="visually-hidden">none</span></span> },
            ]}
          />
        </>
      )}
    </ViewBody>
  );
}

/** How objects depend on each other across the whole catalog: loops, what the most relies on,
 * near-duplicates, what two objects share, chains of a given shape and islands. */
export function DependenciesPage() {
  const [params, update] = useUrlState();
  const view = (VIEWS.find(([v]) => v === params.get("view"))?.[0] ?? "loops") as View;
  const [status, setStatus] = useState("");
  const panel: Record<View, () => ReactNode> = {
    loops: () => <LoopsView />, relied: () => <ReliedView />, islands: () => <IslandsView />,
    duplicates: () => <DuplicatesView />, common: () => <CommonView />, chains: () => <ChainsView />,
  };
  return (
    <div className="stack dep-page">
      <div>
        <h1>Dependency analysis</h1>
        <p className="lede">Loops, what the most relies on, near-copies, shared dependencies, dead ends and islands across the catalog.</p>
      </div>
      <div className="tabs topo-tabs" role="tablist" aria-label="Analyses" onKeyDown={onTabKeys}>
        {VIEWS.map(([id, label]) => (
          <button key={id} id={`dep-tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls="dep-panel" tabIndex={view === id ? 0 : -1}
            className={view === id ? "tab active" : "tab"} onClick={() => update({ view: id === "loops" ? null : id })}>{label}</button>
        ))}
      </div>
      <p className="visually-hidden" role="status">{status}</p>
      <div id="dep-panel" role="tabpanel" aria-labelledby={`dep-tab-${view}`}>
        <StatusContext.Provider value={setStatus}>{panel[view]()}</StatusContext.Provider>
      </div>
    </div>
  );
}
