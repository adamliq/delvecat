import { useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { datasetFields, datasetPath, datasetSearches, datasetsOf, type Calculation, type Dataset } from "../lib/dataModels";
import { typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { ClampText } from "./ClampText";
import { DataTable } from "./DataTable";
import { LazyDetails } from "./LazyDetails";
import { SplCode } from "./SplCode";

/** Dataset panels open at once on the Datasets tab: a model of hundreds, each with
 * hundreds of fields, would otherwise build hundreds of thousands of rows. */
export const MAX_OPEN = 5;
const SEARCHES_SHOWN = 10;
const CALCULATIONS_SHOWN = 3;

function lookupLink(catalog: Catalog, model: Entity, name: string) {
  const target = catalog.edgesFrom(model.id).map((x) => catalog.byId.get(x.to)).find((e) => e?.type === "lookup" && e.name === name);
  return target ? <Link to={entityPath(target.id)}>{name}</Link> : <code>{name}</code>;
}

function CalculationRow({ catalog, model, c }: { catalog: Catalog; model: Entity; c: Calculation }) {
  const outs = (c.outputs ?? []).map((o, i) => <span key={o}>{i > 0 && ", "}<code>{o}</code></span>);
  if (c.type === "lookup") {
    const inputs = Object.entries(c.lookupInputs ?? {}).map(([field, col]) => (field === col ? field : `${field} = ${col}`));
    return <li><strong>Lookup</strong> {c.lookup && lookupLink(catalog, model, c.lookup)} on <code>{inputs.join(", ") || "?"}</code> gives {outs}</li>;
  }
  return (
    <li>
      <strong>{c.type === "geoip" ? "GeoIP" : c.type === "rex" ? "Regular expression" : "Eval"}</strong>
      {c.inputField && <> of <code>{c.inputField}</code></>} gives {outs}
      {c.expression && <ClampText lines={3} block><pre className="code small">{c.expression}</pre></ClampText>}
    </li>
  );
}

/** Each dataset of a data model with its own object (dataModelDataset), by dataset name. */
export function datasetObjects(catalog: Catalog, model: Entity): Map<string, Entity> {
  const out = new Map<string, Entity>();
  catalog.eachEdgeOfType(model.id, true, "contains", (_x, o) => {
    const name = o?.type === "dataModelDataset" ? (o.properties as { datasetName?: string } | undefined)?.datasetName : undefined;
    if (o && name) out.set(name, o);
  });
  return out;
}

const levelOf = (d: Dataset) => datasetPath(d).split(".").length;

/** What a dataset panel shows: constraint, searches, calculations and fields. */
function DatasetBody({ catalog, model, d, objects }: { catalog: Catalog; model: Entity; d: Dataset; objects: Map<string, Entity> }) {
  const fields = useMemo(() => {
    const all = datasetFields(model, d);
    // Its own fields first; inherited ones after, from the nearest ancestor out.
    const order = new Map(datasetPath(d).split(".").reverse().map((n, i) => [n, i]));
    return [...all].sort((a, b) => Number(a.inherited) - Number(b.inherited) || (order.get(a.from) ?? 99) - (order.get(b.from) ?? 99));
  }, [model, d]);
  const searches = useMemo(() => datasetSearches(catalog, model, d), [catalog, model, d]);
  const own = fields.filter((f) => !f.inherited);
  const inherited = fields.length - own.length;
  const from = new Set(fields.filter((f) => f.inherited).map((f) => f.from)).size;
  const [withInherited, setWithInherited] = useState(own.length === 0);
  const [allSearches, setAllSearches] = useState(false);
  const [allCalcs, setAllCalcs] = useState(false);
  const parent = d.parent ? objects.get(d.parent) : undefined;
  const self = objects.get(d.name);
  const calcs = d.calculations ?? [];
  const shownSearches = allSearches ? searches : searches.slice(0, SEARCHES_SHOWN);
  return (
    <div className="stack">
      {d.comment && <ClampText lines={3} as="p">{d.comment}</ClampText>}
      <dl className="facts">
        {self && <><dt>Dataset object</dt><dd><Link to={entityPath(self.id)}>{self.displayName ?? d.name}</Link></dd></>}
        <dt>Inherits from</dt><dd>{parent ? <Link to={entityPath(parent.id)}>{parent.displayName ?? d.parent}</Link> : d.parent ?? "—"}</dd>
        <dt>Constraint</dt>
        <dd>{d.constraint ? <ClampText lines={4} block><SplCode text={d.constraint} catalog={catalog} entity={model} /></ClampText>
          : <span className="muted">none (all of the parent's events)</span>}</dd>
        <dt>Searched by</dt>
        <dd>
          {searches.length ? <SearchesByKind shown={shownSearches} all={searches} />
            : <span className="muted">no search in the catalog names this dataset</span>}
          {searches.length > SEARCHES_SHOWN && (
            <> <button type="button" className="link-btn small" aria-expanded={allSearches} onClick={() => setAllSearches(!allSearches)}>
              {allSearches ? "Show fewer" : `Show all ${searches.length}`}
            </button>
            {self && <> · <Link className="small" to={`${entityPath(self.id)}?tab=relationships`}>all on its Relationships tab</Link></>}</>
          )}
        </dd>
      </dl>
      {calcs.length > 0 && (
        <section>
          <h3>Calculations ({calcs.length})</h3>
          <ul className="plain-list">{(allCalcs ? calcs : calcs.slice(0, CALCULATIONS_SHOWN)).map((c, i) => <CalculationRow key={i} catalog={catalog} model={model} c={c} />)}</ul>
          {calcs.length > CALCULATIONS_SHOWN && (
            <button type="button" className="link-btn small" aria-expanded={allCalcs} onClick={() => setAllCalcs(!allCalcs)}>
              {allCalcs ? "Show fewer" : `Show ${calcs.length - CALCULATIONS_SHOWN} more`}
            </button>
          )}
        </section>
      )}
      {inherited > 0 && own.length > 0 && (
        <label className="small">
          <input type="checkbox" checked={withInherited} onChange={(e) => setWithInherited(e.target.checked)} />{" "}
          Include {inherited.toLocaleString()} inherited field{inherited === 1 ? "" : "s"} (from {from} dataset{from === 1 ? "" : "s"} above it)
        </label>
      )}
      <DataTable
        rows={withInherited ? fields : own}
        rowKey={(f) => f.name}
        csvName={`${model.name}-${d.name}-fields.csv`}
        columns={[
          { label: "Field", value: (f) => f.name, render: (f) => <><code>{f.name}</code>{f.displayName && <span className="muted small"> {f.displayName}</span>}</> },
          { label: "Type", value: (f) => f.type ?? "" },
          { label: "Flags", value: (f) => [f.required && "required", f.multivalue && "multivalue", f.hidden && "hidden"].filter(Boolean).join(", ") },
          { label: "Calculated", value: (f) => f.calculation ?? "", render: (f) => f.calculation ?? <span className="muted">—</span> },
          { label: "Defined in", value: (f) => f.from, render: (f) => (f.inherited ? <span className="muted">{f.from}</span> : "this dataset") },
        ]}
      />
    </div>
  );
}

function DatasetPanel({ catalog, model, d, objects, open, onOpenChange, showPath }: {
  catalog: Catalog; model: Entity; d: Dataset; objects: Map<string, Entity>;
  open: boolean; onOpenChange: (open: boolean) => void; showPath?: boolean;
}) {
  const fields = d.fields?.length ?? 0;
  const own = d.fieldInfo?.length ?? 0;
  const searches = datasetSearches(catalog, model, d).length;
  const level = levelOf(d);
  return (
    <LazyDetails
      className="dataset"
      title={`${model.name}.${datasetPath(d)}`}
      open={open}
      onOpenChange={onOpenChange}
      summary={<><strong>{d.displayName ?? d.name}</strong>{" "}
        <span className="muted small">
          {showPath && level > 1 && <>in {datasetPath(d).split(".").slice(0, -1).slice(-2).join(" › ")}{level > 3 && " (and above)"} · </>}
          {level > 1 && `level ${level} · `}{fields} fields ({own} its own){searches > 0 && ` · ${searches} search${searches === 1 ? "" : "es"}`}
        </span></>}
    >
      {() => <DatasetBody catalog={catalog} model={model} d={d} objects={objects} />}
    </LazyDetails>
  );
}

/** A data model's datasets as a tree, with a filter (by dataset or field name) and at most
 * a few panels open at once. */
export function DataModelTab({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const datasets = datasetsOf(entity);
  const objects = useMemo(() => datasetObjects(catalog, entity), [catalog, entity]);
  const children = useMemo(() => {
    const m = new Map<string, Dataset[]>();
    const names = new Set(datasets.map((d) => d.name));
    for (const d of datasets) {
      const key = d.parent && names.has(d.parent) ? d.parent : "";
      m.set(key, [...(m.get(key) ?? []), d]);
    }
    return m;
  }, [datasets]);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<string[]>([]);
  const [folded, setFolded] = useState<Set<string>>(new Set());
  const [note, setNote] = useState("");
  const q = filter.trim().toLowerCase();
  const matches = useMemo(() => (q ? datasets.filter((d) =>
    [d.name, d.displayName ?? ""].some((x) => x.toLowerCase().includes(q)) || (d.fields ?? []).some((f) => f.toLowerCase().includes(q))) : []), [datasets, q]);

  const toggle = (key: string, now: boolean) => {
    setOpen((was) => {
      if (!now) return was.filter((k) => k !== key);
      const next = [...was.filter((k) => k !== key), key];
      if (next.length > MAX_OPEN) {
        setNote(`At most ${MAX_OPEN} datasets stay open at once: the one opened first was closed.`);
        return next.slice(-MAX_OPEN);
      }
      return next;
    });
  };
  const panel = (d: Dataset, showPath = false) => {
    const key = datasetPath(d);
    return <DatasetPanel catalog={catalog} model={entity} d={d} objects={objects} showPath={showPath}
      open={open.includes(key)} onOpenChange={(now) => toggle(key, now)} />;
  };
  // One row per dataset, in tree order, each indented by its own level (not nested in its
  // parent's box: nesting adds the indents up, and deep models ran off the side).
  const rows = (d: Dataset, depth: number, into: ReactNode[]) => {
    const kids = children.get(d.name) ?? [];
    const isFolded = folded.has(d.name);
    const below = kids.length ? countBelow(d.name, children) : 0;
    const label = d.displayName ?? d.name;
    into.push(
      <div key={datasetPath(d)} className="dataset-node" style={{ ["--depth" as string]: Math.min(depth, 8) }}>
        {kids.length > 0 ? (
          <button type="button" className="subtree-toggle" aria-expanded={!isFolded}
            aria-label={`${isFolded ? "Show" : "Hide"} the ${below} dataset${below === 1 ? "" : "s"} below ${label}`}
            title={`${isFolded ? "Show" : "Hide"} the ${below} dataset${below === 1 ? "" : "s"} below it`}
            onClick={() => setFolded((f) => { const n = new Set(f); if (isFolded) n.delete(d.name); else n.add(d.name); return n; })}>
            {isFolded ? "▸" : "▾"}
          </button>
        ) : <span className="subtree-toggle" aria-hidden="true" />}
        <div className="dataset-node-body">
          {panel(d)}
          {isFolded && <span className="muted small">{below} below it, hidden</span>}
        </div>
      </div>,
    );
    if (!isFolded) for (const k of kids) rows(k, depth + 1, into);
    return into;
  };
  const parents = datasets.filter((d) => (children.get(d.name) ?? []).length > 0).map((d) => d.name);

  return (
    <section className="stack">
      <p className="muted small">Each dataset lists its own fields and those it inherits. Searches are linked to a dataset when they name it
        (<code>from datamodel=Model.Dataset</code>, <code>nodename=</code>, <code>| datamodel Model Dataset</code>, <code>| pivot</code>).</p>
      {datasets.length > 1 && (
        <div className="dataset-tools">
          <input type="search" aria-label="Filter datasets by dataset or field name" placeholder={`Filter ${datasets.length} datasets by dataset or field name`}
            value={filter} onChange={(e) => setFilter(e.target.value)} />
          {q && matches.length > 0 && (
            <button type="button" className="btn btn-small" onClick={() => { setOpen(matches.slice(0, MAX_OPEN).map(datasetPath)); setNote(matches.length > MAX_OPEN ? `The first ${MAX_OPEN} of ${matches.length} are open.` : ""); }}>
              Open {matches.length > MAX_OPEN ? `first ${MAX_OPEN}` : "all"} matching
            </button>
          )}
          {open.length > 0 && <button type="button" className="btn btn-small" onClick={() => { setOpen([]); setNote(""); }}>Close all</button>}
          {!q && parents.length > 0 && (
            folded.size < parents.length
              ? <button type="button" className="btn btn-small" onClick={() => setFolded(new Set(parents))}>Top level only</button>
              : <button type="button" className="btn btn-small" onClick={() => setFolded(new Set())}>Show every level</button>
          )}
        </div>
      )}
      <p className="muted small" role="status" aria-live="polite">{note}</p>
      {q ? (
        matches.length
          ? <>
              <p className="muted small">{matches.length} of {datasets.length} datasets match.</p>
              {matches.map((d) => <div key={datasetPath(d)}>{panel(d, true)}</div>)}
            </>
          : <p className="muted">No dataset or field name contains “{filter.trim()}”.</p>
      ) : (children.get("") ?? []).flatMap((d) => rows(d, 0, []))}
    </section>
  );
}

function countBelow(name: string, children: Map<string, Dataset[]>): number {
  let n = 0;
  const stack = [...(children.get(name) ?? [])];
  for (let guard = 0; stack.length && guard < 100000; guard++) {
    const d = stack.pop()!;
    n++;
    stack.push(...(children.get(d.name) ?? []));
  }
  return n;
}

/** The data model a dataset object belongs to (it contains the dataset). */
export function modelOfDataset(catalog: Catalog, e: Entity): Entity | undefined {
  let model: Entity | undefined;
  catalog.eachEdgeOfType(e.id, false, "contains", (_x, o) => { if (o?.type === "dataModel") model = o; });
  return model ?? catalog.findOne(e.instance, "dataModel", String((e.properties ?? {}).dataModel ?? ""));
}

/** A dataset object's fields, calculations and searches, from its data model. */
export function DatasetTab({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const model = modelOfDataset(catalog, entity);
  const name = String((entity.properties ?? {}).datasetName ?? "");
  const d = model ? datasetsOf(model).find((x) => x.name === name) : undefined;
  const objects = useMemo(() => (model ? datasetObjects(catalog, model) : new Map<string, Entity>()), [catalog, model]);
  if (!model || !d) return <p className="muted">Its data model is not in the catalog.</p>;
  return (
    <section className="stack">
      <p className="muted small">From the data model <Link to={entityPath(model.id)}>{model.displayName ?? model.name}</Link>.</p>
      <DatasetBody catalog={catalog} model={model} d={d} objects={objects} />
    </section>
  );
}

/** The searches naming a dataset, one line per kind with the kind's full count. */
function SearchesByKind({ shown, all }: { shown: Entity[]; all: Entity[] }) {
  const total = new Map<string, number>();
  for (const s of all) total.set(s.type, (total.get(s.type) ?? 0) + 1);
  const groups = new Map<string, Entity[]>();
  for (const s of shown) groups.set(s.type, [...(groups.get(s.type) ?? []), s]);
  const kinds = [...groups.keys()].sort((a, b) => (total.get(b) ?? 0) - (total.get(a) ?? 0) || a.localeCompare(b));
  return (
    <ul className="plain-list">
      {kinds.map((k) => (
        <li key={k}>
          <span className="muted small">{typeLabel(k as Entity["type"])} ({total.get(k)!.toLocaleString()}):</span>{" "}
          {groups.get(k)!.map((s, i) => <span key={s.id}>{i > 0 && ", "}<Link to={entityPath(s.id)}>{s.displayName ?? s.name}</Link></span>)}
        </li>
      ))}
    </ul>
  );
}

/** Where a dataset sits: its data model, then each dataset above it (the middle ones
 * behind "…" when there are many). */
export function DatasetCrumbs({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const [all, setAll] = useState(false);
  const model = modelOfDataset(catalog, entity);
  const objects = useMemo(() => (model ? datasetObjects(catalog, model) : new Map<string, Entity>()), [catalog, model]);
  const path = String((entity.properties ?? {}).path ?? "").split(".").filter(Boolean);
  if (!model) return null;
  const above = path.slice(0, -1);
  const crumb = (n: string) => {
    const o = objects.get(n);
    return o ? <Link to={entityPath(o.id)}>{o.displayName ?? n}</Link> : <span>{n}</span>;
  };
  const shown: (string | null)[] = !all && above.length > 4 ? [above[0], null, ...above.slice(-2)] : above;
  return (
    <nav className="dataset-crumbs" aria-label="Where this dataset is">
      <span className="muted small">In</span>
      <Link to={entityPath(model.id)}>{model.displayName ?? model.name}</Link>
      {shown.map((n, i) => (
        <span key={n ?? `more-${i}`} className="crumb">
          <span className="sep" aria-hidden="true">›</span>{" "}
          {n === null
            ? <button type="button" className="link-btn" title={above.slice(1, -2).join(" › ")} onClick={() => setAll(true)}>… {above.length - 3} more</button>
            : crumb(n)}
        </span>
      ))}
    </nav>
  );
}
