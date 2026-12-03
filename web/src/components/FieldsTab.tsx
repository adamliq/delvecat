import { useMemo, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { effectiveDescription } from "../lib/annotate";
import { entityPath } from "../lib/routes";
import { AnnotationChips } from "./EntityBits";
import { Meter } from "./Meter";
import { PropValue } from "./PropValue";

interface Table {
  caption: string;
  columns: string[];
  rows: { key: string; cells: ReactNode[] }[];
}

type Obj = Record<string, unknown>;
const props = (e: Entity) => (e.properties ?? {}) as Obj;
const observed = (e: Entity) => (props(e).observed ?? {}) as Obj;
const pct = (v: unknown) => (typeof v === "number" ? `${Math.round(v * 100)}%` : "—");
const num = (v: unknown) => (typeof v === "number" ? v.toLocaleString() : "—");
const link = (e: Entity, label?: string) => <Link to={entityPath(e.id)}>{label ?? e.displayName ?? e.name}</Link>;

/** The "schema" of an entity, when its type has one. */
export function fieldsTable(catalog: Catalog, e: Entity): Table | null {
  const p = props(e);
  switch (e.type) {
    case "sourcetype": {
      const fields = catalog
        .edgesFrom(e.id)
        .filter((x) => x.type === "contains")
        .map((x) => catalog.byId.get(x.to))
        .filter((f): f is Entity => f?.type === "field")
        .sort((a, b) => Number(observed(b).coverage ?? 0) - Number(observed(a).coverage ?? 0));
      if (!fields.length) return null;
      // Counted once per field (each row shows it twice and the scale needs the largest).
      const readerCounts = new Map(fields.map((f) => [f.id, catalog.edgesTo(f.id).filter((x) => x.type === "readsField").length]));
      const readers = (f: Entity) => readerCounts.get(f.id) ?? 0;
      const maxDistinct = fields.reduce((m, f) => Math.max(m, Number(observed(f).distinctCount ?? 0)), 1);
      const maxReaders = Math.max(1, ...readerCounts.values());
      return {
        caption: "Fields seen in sampled events (search-time extractions, aliases, lookups included) and fields defined in props.conf. Used by counts the searches, dashboards and configuration that read each field.",
        columns: ["Field", "Fill rate", "Distinct values", "Numeric", "Used by", "Annotations"],
        rows: fields.map((f) => {
          const description = effectiveDescription(f);
          const n = readers(f);
          return {
          key: f.id,
          cells: [
            <>{link(f)}{description && <div className="muted small">{description}</div>}</>,
            <Meter value={observed(f).coverage} max={1} label={pct(observed(f).coverage)} name={`Fill rate of ${f.displayName ?? f.name}`} />,
            <Meter value={observed(f).distinctCount} max={maxDistinct} label={num(observed(f).distinctCount)} name={`Distinct values of ${f.displayName ?? f.name}`} />,
            props(f).numeric === undefined ? "—" : props(f).numeric ? "Yes" : "No",
            <Meter value={n} max={maxReaders} name={`Objects using ${f.displayName ?? f.name}`}
              label={n ? <Link to={entityPath(f.id)}>{n}</Link> : <span className="muted">0</span>} />,
            <AnnotationChips entity={f} compact />,
          ],
          };
        }),
      };
    }
    case "index": {
      const sts = catalog
        .edgesTo(e.id)
        .filter((x) => x.type === "feeds")
        .map((x) => catalog.byId.get(x.from))
        .filter((s): s is Entity => s?.type === "sourcetype");
      if (!sts.length) return null;
      const count = (s: Entity) => Number(((observed(s).eventsByIndex ?? {}) as Obj)[e.name] ?? 0);
      return {
        caption: `Sourcetypes observed in this index (${String(sts[0] && observed(sts[0]).window || "")})`,
        columns: ["Sourcetype", "Events", "Last seen", "Annotations"],
        rows: sts.sort((a, b) => count(b) - count(a)).map((s) => ({
          key: s.id,
          cells: [link(s), count(s).toLocaleString(), String(observed(s).lastSeen ?? "—"), <AnnotationChips entity={s} compact />],
        })),
      };
    }
    case "dataModel": {
      const datasets = (p.datasets ?? []) as Obj[];
      if (!datasets.length) return null;
      return {
        caption: "Datasets",
        columns: ["Dataset", "Parent", "Fields", "Constraint"],
        rows: datasets.map((d, i) => ({
          key: String(d.name ?? i),
          cells: [String(d.displayName ?? d.name ?? ""), String(d.parent ?? "—"), <PropValue value={d.fields} />,
            d.constraint ? <code>{String(d.constraint)}</code> : "—"],
        })),
      };
    }
    case "kvCollection": {
      const fields = Object.entries((p.fields ?? {}) as Obj);
      if (!fields.length) return null;
      const accelerated = JSON.stringify(p.acceleratedFields ?? {});
      return {
        caption: "Collection fields",
        columns: ["Field", "Type", "Accelerated"],
        rows: fields.map(([name, type]) => ({
          key: name,
          cells: [name, String(type), accelerated.includes(`"${name}"`) ? "Yes" : "No"],
        })),
      };
    }
    case "streamDefinition": {
      const fields = (p.fields ?? []) as string[];
      if (!fields.length) return null;
      return { caption: `Fields captured by this stream (sourcetype ${String(p.sourcetype ?? "")})`,
        columns: ["Field"], rows: fields.map((f) => ({ key: f, cells: [f] })) };
    }
    case "dbLookup": {
      const inputs = (p.inputFields ?? []) as string[];
      const outputs = (p.outputFields ?? []) as string[];
      if (!inputs.length && !outputs.length) return null;
      return { caption: "Lookup fields", columns: ["Field", "Role"],
        rows: [...inputs.map((f) => ({ key: `in:${f}`, cells: [f, "input"] })),
               ...outputs.map((f) => ({ key: `out:${f}`, cells: [f, "output"] }))] };
    }
    case "lookup": {
      const fields = (p.fields ?? []) as string[];
      if (!fields.length) return null;
      return { caption: "Lookup fields", columns: ["Field"], rows: fields.map((f) => ({ key: f, cells: [f] })) };
    }
    default:
      return null;
  }
}

/** How many rows fieldsTable has (0 for none), without building them: for the tab's label. */
export function fieldsCount(catalog: Catalog, e: Entity): number {
  const p = props(e);
  const list = (v: unknown) => (Array.isArray(v) ? v.length : 0);
  switch (e.type) {
    case "sourcetype": {
      let n = 0;
      for (const x of catalog.edgesFrom(e.id)) if (x.type === "contains" && catalog.byId.get(x.to)?.type === "field") n++;
      return n;
    }
    case "index": {
      let n = 0;
      for (const x of catalog.edgesTo(e.id)) if (x.type === "feeds" && catalog.byId.get(x.from)?.type === "sourcetype") n++;
      return n;
    }
    case "dataModel": return list(p.datasets);
    case "kvCollection": return Object.keys((p.fields ?? {}) as Obj).length;
    case "streamDefinition":
    case "lookup": return list(p.fields);
    case "dbLookup": return list(p.inputFields) + list(p.outputFields);
    default: return 0;
  }
}

/** An object's fields table, built when the tab is shown (once per object). */
export function FieldsTab({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const table = useMemo(() => fieldsTable(catalog, entity), [catalog, entity]);
  if (!table) return null;
  return (
    <section>
      <p className="muted small">{table.caption}</p>
      <div className="table-wrap">
        <table className="mini-table">
          <thead><tr>{table.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
          <tbody>
            {table.rows.map((r) => (
              <tr key={r.key}>{r.cells.map((c, i) => <td key={i}>{c}</td>)}</tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

