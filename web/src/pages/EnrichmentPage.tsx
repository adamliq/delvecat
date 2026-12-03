import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { DataTable, type Column } from "../components/DataTable";
import { EnrichmentForm, useSuggestions } from "../components/EnrichmentForm";
import { StatTile, StatTiles } from "../components/StatTile";
import type { EntityType } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import {
  ENRICHABLE,
  howLabel,
  resolveAll,
  VALUE_FIELDS,
  VALUE_LABEL,
  type EnrichableType,
  type EnrichedRow,
  type Enrichment,
  type EnrichmentInput,
  type ResolvedValue,
  type ValueField,
} from "../lib/enrichment";
import { pluralTypeLabel, typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { useEnrichment } from "../lib/useEnrichment";
import { useUrlState } from "../lib/urlState";

const LOWER: Record<ValueField, string> = { vendor: "a vendor", product: "a product", systemId: "a system ID", owner: "an owner" };
const NO: Record<ValueField, string> = { vendor: "No vendor", product: "No product", systemId: "No system ID", owner: "No owner" };

const MISSING = ["any", ...VALUE_FIELDS] as const;
type Missing = (typeof MISSING)[number] | "";

const cell = (v: ResolvedValue | undefined, nameOf: (id: string) => string) =>
  v ? <span title={howLabel(v, nameOf)}>{v.value}{v.how !== "set" && <span className="muted small"> · {v.how === "rule" ? "rule" : "inherited"}</span>}</span> : <span className="muted">—</span>;

/** Vendor, product, system ID and owner, entered by hand for inputs, sourcetypes, sources
 * and hosts: the entries, what they cover, and what still has none. */
export function EnrichmentPage() {
  const { catalog } = useCatalog();
  const en = useEnrichment();
  const [params, set] = useUrlState();
  const [editing, setEditing] = useState<EnrichmentInput | null>(null);
  const suggestions = useSuggestions(en.entries);
  const stacks = useMemo(() => catalog.bundle.instances.map((i) => i.id), [catalog]);
  const rows = useMemo(() => resolveAll(catalog, en.entries), [catalog, en.entries]);
  const nameOf = (id: string) => catalog.byId.get(id)?.name ?? id;

  // How many objects each entry gives a value to (the entry wins for at least one value).
  const reach = useMemo(() => {
    const n = new Map<string, number>();
    for (const r of rows) {
      const seen = new Set<string>();
      for (const f of VALUE_FIELDS) {
        const v = r.values[f];
        if (v && v.how !== "inherited" && !seen.has(v.entry._key)) {
          seen.add(v.entry._key);
          n.set(v.entry._key, (n.get(v.entry._key) ?? 0) + 1);
        }
      }
    }
    return n;
  }, [rows]);

  const typeParam = params.get("type");
  const type = (ENRICHABLE as readonly string[]).includes(typeParam ?? "") ? (typeParam as EnrichableType) : "";
  const missing = ((MISSING as readonly string[]).includes(params.get("missing") ?? "") ? params.get("missing") : "") as Missing;
  const shown = useMemo(
    () =>
      rows.filter(
        (r) =>
          (!type || r.entity.type === type) &&
          (!missing || (missing === "any" ? VALUE_FIELDS.some((f) => !r.values[f]) : !r.values[missing])),
      ),
    [rows, type, missing],
  );

  const count = (t: EnrichableType | "", f?: ValueField) =>
    rows.filter((r) => (!t || r.entity.type === t) && (f ? r.values[f] : VALUE_FIELDS.some((x) => r.values[x]))).length;
  const total = (t: EnrichableType | "") => rows.filter((r) => !t || r.entity.type === t).length;

  const groups = useMemo(() => {
    const byVendor = new Map<string, { vendor: string; product: string; counts: Record<string, number> }>();
    const bySystem = new Map<string, { system: string; owners: Set<string>; counts: Record<string, number> }>();
    for (const r of rows) {
      const t = r.entity.type;
      if (r.values.vendor || r.values.product) {
        const vendor = r.values.vendor?.value ?? "";
        const product = r.values.product?.value ?? "";
        const k = `${vendor.toLowerCase()}\u0000${product.toLowerCase()}`;
        const g = byVendor.get(k) ?? { vendor, product, counts: {} };
        g.counts[t] = (g.counts[t] ?? 0) + 1;
        byVendor.set(k, g);
      }
      if (r.values.systemId) {
        const system = r.values.systemId.value;
        const g = bySystem.get(system.toLowerCase()) ?? { system, owners: new Set<string>(), counts: {} };
        g.counts[t] = (g.counts[t] ?? 0) + 1;
        if (r.values.owner) g.owners.add(r.values.owner.value);
        bySystem.set(system.toLowerCase(), g);
      }
    }
    return { vendors: [...byVendor.values()], systems: [...bySystem.values()] };
  }, [rows]);

  const countCols = <T extends { counts: Record<string, number> },>(): Column<T>[] =>
    ENRICHABLE.map((t) => ({ label: pluralTypeLabel(t as EntityType), value: (g: T) => g.counts[t] ?? 0, className: "num" }));

  const entryCols: Column<Enrichment>[] = [
    { label: "Kind", value: (e) => typeLabel(e.type as EntityType) },
    { label: "Name or pattern", value: (e) => e.pattern, render: (e) => <code>{e.pattern}</code> },
    { label: "Stack", value: (e) => e.instance ?? "every stack" },
    ...VALUE_FIELDS.map((f): Column<Enrichment> => ({ label: VALUE_LABEL[f], value: (e) => e[f] ?? "" })),
    { label: "Applies to", value: (e) => reach.get(e._key) ?? 0, className: "num", render: (e) => {
      const n = reach.get(e._key) ?? 0;
      return n ? n.toLocaleString() : <span className="muted" title="No object matches, or more specific entries set every value">0</span>;
    } },
    { label: "Entered", value: (e) => e.at, render: (e) => <span className="muted small">{e.by ? `${e.by}, ` : ""}{e.at ? new Date(e.at).toLocaleDateString() : ""}</span> },
    ...(en.canWrite
      ? [{ label: "", value: () => "", noSort: true, render: (e: Enrichment) => (
          <span className="row-actions">
            <button type="button" className="btn btn-small" onClick={() => setEditing(e)}>Change</button>{" "}
            <button type="button" className="btn btn-small" onClick={() => void en.remove(e._key)}>Remove</button>
          </span>
        ) }]
      : []),
  ];

  const objectCols: Column<EnrichedRow>[] = [
    { label: "Object", value: (r) => r.entity.name, render: (r) => <Link to={entityPath(r.entity.id)}>{r.entity.name}</Link> },
    { label: "Kind", value: (r) => typeLabel(r.entity.type) },
    ...(stacks.length > 1 ? [{ label: "Stack", value: (r: EnrichedRow) => r.entity.instance }] : []),
    ...VALUE_FIELDS.map((f): Column<EnrichedRow> => ({ label: VALUE_LABEL[f], value: (r) => r.values[f]?.value ?? "", render: (r) => cell(r.values[f], nameOf) })),
  ];

  const startNew = () => setEditing({ type: type || "host", pattern: "" });

  return (
    <div className="enrich-page">
      <h1>Systems and vendors</h1>
      <p className="muted small">
        Vendor, product, system ID and owner of inputs, sourcetypes, sources and hosts, entered by hand. An entry names one object, or many with a
        pattern (<code>web-*</code>, <code>pan:*</code>); the most specific entry wins, and inputs take vendor and product from the sourcetype they feed.
        Kept {en.where}; changes apply at once, without a new build. Email addresses are not accepted.
      </p>
      {en.error && <p className="error" role="alert">{en.error}</p>}

      <StatTiles label="Coverage">
        <StatTile value={en.loaded ? count("") : undefined} of={total("")} label="Objects with any value" />
        {VALUE_FIELDS.map((f) => (
          <StatTile key={f} value={en.loaded ? count("", f) : undefined} of={total("")} label={`With ${LOWER[f]}`}
            onClick={() => set({ missing: f, type: null })} title={`Show objects with ${LOWER[f].replace(/^an? /, "no ")}`} />
        ))}
      </StatTiles>

      <section>
        <div className="results-bar">
          <h2>Entries <span className="muted small">({en.entries.length.toLocaleString()})</span></h2>
          {en.canWrite && !editing && <button type="button" className="btn btn-small" onClick={startNew}>Add an entry</button>}
        </div>
        {!en.canWrite && en.loaded && <p className="muted small">Catalog publishers (the delvecat_publisher role) and admins enter them.</p>}
        {editing && (
          <EnrichmentForm key={`${editing.type}|${editing.instance ?? ""}|${editing.pattern}`} initial={editing} stacks={stacks} suggestions={suggestions}
            onCancel={() => setEditing(null)} onSave={async (e) => { await en.save(e); setEditing(null); }} />
        )}
        {!en.loaded ? <p className="muted" role="status">Loading…</p> : (
          <DataTable rows={en.entries} columns={entryCols} rowKey={(e) => e._key} csvName="delvecat-systems-entries"
            label="Entries" initialSort={{ column: 1, dir: "ascending" }}
            empty={<p className="muted">None yet.{en.canWrite ? " Add one, or open a host, source, sourcetype or input and enter its values there." : ""}</p>} />
        )}
      </section>

      <section>
        <h2>By vendor and product</h2>
        <DataTable rows={groups.vendors} rowKey={(g) => `${g.vendor}|${g.product}`} csvName="delvecat-vendors" label="By vendor and product"
          columns={[{ label: "Vendor", value: (g) => g.vendor }, { label: "Product", value: (g) => g.product }, ...countCols<(typeof groups.vendors)[number]>()]}
          empty={<p className="muted">No vendor or product entered yet.</p>} />
      </section>

      <section>
        <h2>By system</h2>
        <DataTable rows={groups.systems} rowKey={(g) => g.system} csvName="delvecat-systems" label="By system"
          columns={[
            { label: "System ID", value: (g) => g.system },
            { label: "Owners", value: (g) => [...g.owners].sort().join(", ") },
            ...countCols<(typeof groups.systems)[number]>(),
          ]}
          empty={<p className="muted">No system ID entered yet.</p>} />
      </section>

      <section>
        <div className="results-bar">
          <h2>Objects</h2>
          <div className="enrich-filters">
            <label>
              Kind{" "}
              <select value={type} onChange={(e) => set({ type: e.target.value || null })}>
                <option value="">All</option>
                {ENRICHABLE.map((t) => <option key={t} value={t}>{pluralTypeLabel(t as EntityType)} ({total(t).toLocaleString()})</option>)}
              </select>
            </label>
            <label>
              Show{" "}
              <select value={missing} onChange={(e) => set({ missing: e.target.value || null })}>
                <option value="">All</option>
                <option value="any">Missing any value</option>
                {VALUE_FIELDS.map((f) => <option key={f} value={f}>{NO[f]}</option>)}
              </select>
            </label>
          </div>
        </div>
        <DataTable rows={shown} columns={objectCols} rowKey={(r) => r.entity.id} csvName="delvecat-systems-objects" label="Objects"
          empty={<p className="muted">No objects match.</p>} />
      </section>
    </div>
  );
}

