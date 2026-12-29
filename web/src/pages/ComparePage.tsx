import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { termsOfField } from "../lib/glossaryFields";
import { entityPath, glossaryPath } from "../lib/routes";
import { compareSchemas, dataModelFields, fieldType, nullRate, schemaObjects, type CompareStatus } from "../lib/schema";
import { CompareMany, MAX_SCHEMAS } from "../components/CompareMany";
import { ManyPicker, SELECT_MAX } from "../components/ManyPicker";
import { typeLabel } from "../lib/labels";
import { useHistoryParams } from "../lib/urlState";
import { StatTile, StatTiles } from "../components/StatTile";

const STATUS: Record<CompareStatus, { label: string; icon: string }> = {
  onlyA: { label: "Only in A", icon: "A" },
  same: { label: "Shared, same type", icon: "✓" },
  differs: { label: "Shared, type differs", icon: "!" },
  onlyB: { label: "Only in B", icon: "B" },
};
const ORDER: CompareStatus[] = ["onlyA", "same", "differs", "onlyB"];

const pct = (n?: number) => (n === undefined ? "—" : `${Math.round(n * 1000) / 10}%`);
const typeOf = (f?: Entity) => (f ? (fieldType(f) === "unknown" ? ((f.properties as { lookup?: unknown } | undefined)?.lookup ? "lookup field" : "config") : fieldType(f)) : undefined);

export function ComparePage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useHistoryParams();
  const options = useMemo(() => schemaObjects(catalog), [catalog]);
  const optionById = useMemo(() => new Map(options.map((o) => [o.id, o])), [options]);
  const models = useMemo(() => catalog.ofType("dataModel").filter((e) => dataModelFields(e).names.size > 0), [catalog]);
  const optionLabel = (o: Entity) =>
    `${o.displayName ?? o.name}${o.type !== "sourcetype" ? ` (${typeLabel(o.type).replace(/\b([A-Z])(?=[a-z])/g, (c) => c.toLowerCase())})` : ""}${catalog.bundle.instances.length > 1 ? ` (${o.instance})` : ""}`;
  // Thousands of schemas: a box that finds one rather than a select of every one.
  const bigList = options.length > SELECT_MAX;
  const pairs = useMemo(() => (bigList ? options.map((o): [string, string] => [o.id, optionLabel(o)]) : []), [options, bigList]); // eslint-disable-line react-hooks/exhaustive-deps
  // Each stack has its own copy of a data model: name the stack when there are several.
  const modelLabel = (m: Entity) => `${m.displayName ?? m.name}${catalog.bundle.instances.length > 1 ? ` (${m.instance})` : ""}`;
  const optionGroups = (list: Entity[]) =>
    ([["Sourcetypes", list.filter((o) => o.type === "sourcetype")], ["Lookups and KV Store collections", list.filter((o) => o.type !== "sourcetype")]] as [string, Entity[]][])
      .filter(([, xs]) => xs.length > 0)
      .map(([g, xs]) => <optgroup key={g} label={g}>{xs.map((o) => <option key={o.id} value={o.id}>{optionLabel(o)}</option>)}</optgroup>);
  // Only schemas the pickers offer (not an index or a data model); B defaults to one other than A.
  const a: Entity | undefined = optionById.get(params.get("a") ?? "") ?? options[0];
  // An address naming the same schema twice gets another B: a schema compared with itself says nothing.
  const asked = optionById.get(params.get("b") ?? "");
  const b: Entity | undefined = (asked !== a ? asked : undefined) ?? options.find((o) => o !== a) ?? options[0];
  const showParam = params.get("show");
  const filter = ORDER.find((s) => s === showParam) ?? null;
  const many = params.get("mode") === "many";
  const rows = useMemo(() => (!many && a && b ? compareSchemas(catalog, a, b) : []), [catalog, many, a, b]);
  const counts = useMemo(() => Object.fromEntries(ORDER.map((s) => [s, rows.filter((r) => r.status === s).length])) as Record<CompareStatus, number>, [rows]);
  const shown = useMemo(() => (filter ? rows.filter((r) => r.status === filter) : rows), [rows, filter]);
  const termsOf = useMemo(() => new Map(shown.map((r) => [r.name, termsOfField(catalog, r.a ?? r.b!)])), [catalog, shown]);
  const set = (k: string, v: string | null) => {
    const next = new URLSearchParams(params);
    if (v === null) next.delete(k);
    else next.set(k, v);
    // Choosing for one side the schema the other side shows swaps them.
    if (k === "a" && v && v === b?.id && a) next.set("b", a.id);
    if (k === "b" && v && v === a?.id && b) next.set("a", b.id);
    if (!next.get("a") && a) next.set("a", a.id);
    if (!next.get("b") && b) next.set("b", b.id);
    setParams(next);
  };

  if (!a || !b || options.length < 2) {
    return (
      <div className="stack">
        <h1>Compare schemas</h1>
        <p className="muted">Comparing needs at least two sourcetypes or lookups with fields. Build the bundle with <code>--fields</code> to sample sourcetype fields.</p>
      </div>
    );
  }
  const manyIds = params.getAll("x");
  const setMany = (ids: string[]) => {
    const next = new URLSearchParams(params);
    next.set("mode", "many");
    next.delete("x");
    ids.slice(0, MAX_SCHEMAS).forEach((id) => next.append("x", id));
    setParams(next);
  };
  const modeSwitch = (
    <div className="seg" role="group" aria-label="Compare">
      <button type="button" aria-pressed={!many} className={!many ? "active" : undefined}
        onClick={() => { const next = new URLSearchParams(params); next.delete("mode"); setParams(next); }}>Two schemas</button>
      <button type="button" aria-pressed={many} className={many ? "active" : undefined}
        onClick={() => setMany(manyIds.length ? manyIds : [a.id, b.id])}>Several, or against a data model</button>
    </div>
  );
  if (many) {
    const ids = manyIds.length ? manyIds : [a.id, b.id];
    return (
      <div className="stack">
        <div>
          <h1>Compare schemas</h1>
          <p className="lede">Up to {MAX_SCHEMAS} sourcetypes, lookups and data models side by side: the fields each has, the ones they all share, and the data model fields a sourcetype lacks.</p>
        </div>
        {modeSwitch}
        {bigList ? (
          <label className="sort">Add
            {/* Keyed on the list: once one is added, the box is empty again. */}
            <ManyPicker key={ids.join()} value="" ariaLabel="Add a sourcetype, lookup or data model"
              options={[...pairs, ...models.map((m): [string, string] => [m.id, `${modelLabel(m)} (data model)`])].filter(([id]) => !ids.includes(id))}
              onChange={(v) => v && ids.length < MAX_SCHEMAS && setMany([...ids.filter((x) => x !== v), v])} />
          </label>
        ) : (
        <label className="sort">Add
          <select value="" onChange={(e) => e.target.value && setMany([...ids.filter((x) => x !== e.target.value), e.target.value])} disabled={ids.length >= MAX_SCHEMAS}>
            <option value="">a sourcetype, lookup or data model…</option>
            {optionGroups(options.filter((o) => !ids.includes(o.id)))}
            {models.length > 0 && (
              <optgroup label="Data models">
                {models.filter((m) => !ids.includes(m.id)).map((m) => <option key={m.id} value={m.id}>{modelLabel(m)}</option>)}
              </optgroup>
            )}
          </select>
        </label>
        )}
        <CompareMany catalog={catalog} ids={ids} onRemove={(id) => setMany(ids.filter((x) => x !== id))} />
      </div>
    );
  }
  const sharedPct = rows.length ? Math.round((100 * (counts.same + counts.differs)) / rows.length) : 0;
  const select = (k: "a" | "b", value: Entity) => (bigList ? (
    <ManyPicker value={value.id} options={pairs} onChange={(v) => set(k, v)} ariaLabel={k === "a" ? "Schema A" : "Schema B"} allLabel={undefined} />
  ) : (
    <select value={value.id} onChange={(e) => set(k, e.target.value)} aria-label={k === "a" ? "Schema A" : "Schema B"}>
      {optionGroups(options)}
    </select>
  ));

  return (
    <div className="stack">
      <div>
        <h1>Compare schemas</h1>
        <p className="lede">Which fields two sourcetypes or lookups share, and where the same field name holds a different type.</p>
      </div>
      {modeSwitch}
      <div className="cmp-pick">
        <label><span className="cmp-key cmp-a">A</span> {select("a", a)}</label>
        <button type="button" className="btn btn-small" onClick={() => { const next = new URLSearchParams(params); next.set("a", b.id); next.set("b", a.id); setParams(next); }}>Swap</button>
        <label><span className="cmp-key cmp-b">B</span> {select("b", b)}</label>
      </div>
      <StatTiles label="Comparison at a glance">
        <StatTile value={`${sharedPct}%`} label="of field names are shared" />
        <StatTile value={counts.same.toLocaleString()} label="shared, same type" />
        <StatTile value={counts.differs.toLocaleString()} label="shared, type differs" severity={counts.differs ? "warning" : undefined} />
        <StatTile value={`${counts.onlyA} · ${counts.onlyB}`} label="only in A · only in B" />
      </StatTiles>

      <figure className="segbar-figure">
        <div className="segbar" role="img" aria-label={ORDER.map((s) => `${STATUS[s].label}: ${counts[s]}`).join(", ")}>
          {ORDER.filter((s) => counts[s] > 0).map((s) => (
            <span key={s} className={`seg seg-${s}`} style={{ flexGrow: counts[s] }} title={`${STATUS[s].label}: ${counts[s]} (${Math.round((100 * counts[s]) / rows.length)}%)`}>
              {counts[s] / rows.length >= 0.06 && <span className="seg-label">{counts[s]}</span>}
            </span>
          ))}
        </div>
        <ul className="legend" aria-label="Legend">
          {ORDER.map((s) => <li key={s}><span className={`seg-swatch seg-${s}`} aria-hidden>{STATUS[s].icon}</span>{STATUS[s].label}</li>)}
        </ul>
      </figure>

      <section>
        <div className="results-bar">
          <h2>Field by field</h2>
          <div className="view-switch" role="group" aria-label="Show">
            <button type="button" className={`btn btn-small${!filter ? " btn-selected" : ""}`} aria-pressed={!filter} onClick={() => set("show", null)}>All {rows.length}</button>
            {ORDER.map((s) => (
              <button key={s} type="button" className={`btn btn-small${filter === s ? " btn-selected" : ""}`} aria-pressed={filter === s} onClick={() => set("show", s)}>
                {STATUS[s].label} {counts[s]}
              </button>
            ))}
          </div>
        </div>
        <div className="table-wrap table-scrolls">
          <table className="mini-table"><caption className="visually-hidden">Fields compared</caption>
            <thead><tr><th>Field</th><th>Status</th><th>Type in A</th><th>Type in B</th><th>Null rate A / B</th><th>Glossary term</th></tr></thead>
            <tbody>
              {shown.length === 0 && <tr><td colSpan={6} className="muted">No fields in this group.</td></tr>}
              {shown.map((r) => {
                const terms = termsOf.get(r.name) ?? [];
                return (
                  <tr key={r.name}>
                    <td><code>{r.name}</code></td>
                    <td><span className={`status-chip seg-chip-${r.status}`}><span aria-hidden>{STATUS[r.status].icon}</span> {STATUS[r.status].label}</span></td>
                    <td>{r.a ? <Link to={entityPath(r.a.id)} aria-label={`${r.name} in A: ${typeOf(r.a)}`}>{typeOf(r.a)}</Link> : <span className="muted">absent</span>}</td>
                    <td>{r.b ? <Link to={entityPath(r.b.id)} aria-label={`${r.name} in B: ${typeOf(r.b)}`}>{typeOf(r.b)}</Link> : <span className="muted">absent</span>}</td>
                    <td className="num">{r.a ? pct(nullRate(r.a)) : "–"} / {r.b ? pct(nullRate(r.b)) : "–"}</td>
                    <td>{terms.length ? terms.map((t, i) => <span key={t}>{i > 0 && ", "}<Link to={glossaryPath(t)}>{t}</Link></span>) : <span className="muted">—</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
