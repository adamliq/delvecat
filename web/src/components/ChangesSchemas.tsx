import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import type { RangeChanges } from "../lib/changes";
import { typeLabel } from "../lib/labels";
import { entityPath } from "../lib/routes";
import { removedMark, SCHEMA_LIST_CAP, schemaChanges, type FieldChange, type FieldHolder } from "../lib/schemaChanges";
import { DataTable } from "./DataTable";
import { StackTag } from "./StackTag";

function Holder({ h, multi }: { h: FieldHolder; multi: boolean }) {
  return (
    <>
      {h.entity ? <Link to={`${entityPath(h.entity.id)}${h.type === "sourcetype" ? "?tab=fields" : ""}`}>{h.name}</Link> : h.name}
      {multi && <StackTag instance={h.stack} />}
    </>
  );
}

function Readers({ list }: { list: Entity[] }) {
  if (!list.length) return null;
  return (
    <details className="small">
      <summary>{list.length.toLocaleString()} reader{list.length === 1 ? "" : "s"}</summary>
      <ul className="plain-list">{list.slice(0, 50).map((e) => <li key={e.id}><span className="muted rel-type">{typeLabel(e.type)}</span> <Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link></li>)}</ul>
      {list.length > 50 && <p className="muted">The first 50 are shown.</p>}
    </details>
  );
}

/**
 * Changes, Schemas: the fields sourcetypes, lookups, KV store collections and data model
 * datasets gained and lost over the selected builds, and fields whose type changed. A
 * removed field searches still read "breaks N searches"; a sampled field only missing from
 * this sample is said so.
 */
export function ChangesSchemas({ catalog, changes, latest = true }: { catalog: Catalog; changes: RangeChanges; latest?: boolean }) {
  const s = useMemo(() => schemaChanges(catalog, changes, latest), [catalog, changes, latest]);
  const multi = catalog.bundle.instances.length > 1;
  const [pick, setPick] = useState("");
  const keep = (c: FieldChange) => !pick || c.holder.key === pick;
  const shown = { added: s.added.filter(keep), removed: s.removed.filter(keep), typed: s.typed.filter(keep) };
  const breaking = s.removed.filter((c) => c.firm && c.readers?.length).length;
  const spread = s.added.filter((c) => c.spread).length;
  const stackCol = multi ? [{ label: "Stack", value: (c: FieldChange) => catalog.bundle.instances.find((i) => i.id === c.holder.stack)?.name ?? c.holder.stack }] : [];
  const holderCols = [
    { label: "Object", value: (c: FieldChange) => c.holder.name, render: (c: FieldChange) => <Holder h={c.holder} multi={multi} /> },
    { label: "Type", value: (c: FieldChange) => typeLabel(c.holder.type as Entity["type"]) },
  ];
  const field = { label: "Field", value: (c: FieldChange) => c.field, render: (c: FieldChange) => c.id && catalog.byId.has(c.id) ? <Link to={entityPath(c.id)}><code>{c.field}</code></Link> : <code>{c.field}</code> };
  if (!s.added.length && !s.removed.length && !s.typed.length) {
    return (
      <div className="stack">
        <p className="muted">No field was added, removed or changed type in this range{s.noDetails ? `; ${s.noDetails.toLocaleString()} modified lookups, collections, datasets or fields have no details kept` : ""}.</p>
        <p className="muted small">Sourcetype fields come from configuration (extractions, aliases, calculated fields) and, with field sampling on, from a sample of events.</p>
      </div>
    );
  }
  return (
    <div className="stack changes-schemas">
      <p className="muted small">
        Fields gained and lost by sourcetypes (from configuration and from sampled events), lookups, KV store collections and data model datasets, and fields whose type changed.
        What still reads a removed field (searches, dashboards, macros and other objects whose SPL uses it) is worked out from the latest build: field-level relationships are not compared between builds.
        A field from a sample is only sure to be gone when its sourcetype was sampled in both builds; otherwise it is marked <em>not seen in this sample</em>.
      </p>
      <div className="chips">
        {breaking > 0 && <span className="chip chip-warn">{breaking.toLocaleString()} removed field{breaking === 1 ? "" : "s"} still read</span>}
        {spread > 0 && <span className="chip chip-warn">{spread.toLocaleString()} sensitive field spread{spread === 1 ? "" : "s"}</span>}
        <span className="chip">{s.added.length.toLocaleString()} added</span>
        <span className="chip">{s.removed.length.toLocaleString()} removed</span>
        <span className="chip">{s.typed.length.toLocaleString()} type change{s.typed.length === 1 ? "" : "s"}</span>
      </div>
      {s.notLatest && <p className="muted small">This range ends before the latest build: what reads a removed field, which sourcetypes were sampled and which fields are sensitive are those of the latest build, not of the range&apos;s end.</p>}
      {s.capped && <p className="muted small">Each list stops at {SCHEMA_LIST_CAP.toLocaleString()} fields; the By object counts are of every change.</p>}
      {s.noDetails > 0 && <p className="muted small">{s.noDetails.toLocaleString()} modified lookups, collections, datasets or fields have no settings before and after kept (a public catalog lists what changed, not how): their field lists and types are not compared.</p>}
      <section aria-labelledby="sc-by-h">
        <h3 id="sc-by-h">By object</h3>
        <div className="table-wrap">
          <table className="mini-table changes-by-type" aria-labelledby="sc-by-h">
            <thead><tr><th scope="col">Object</th><th scope="col" className="num">Added</th><th scope="col" className="num">Removed</th><th scope="col" className="num">Type changed</th><th scope="col" className="num">Reads broken</th></tr></thead>
            <tbody>
              {s.holders.map((x) => (
                <tr key={x.holder.key} className={pick === x.holder.key ? "selected" : ""}>
                  <th scope="row">
                    <span className="muted rel-type">{typeLabel(x.holder.type as Entity["type"])}</span>{" "}
                    <button type="button" className="link-btn" aria-pressed={pick === x.holder.key} onClick={() => setPick(pick === x.holder.key ? "" : x.holder.key)}>{x.holder.name}</button>
                    {multi && <StackTag instance={x.holder.stack} />}
                  </th>
                  <td className="num">{x.added ? `+${x.added.toLocaleString()}` : <span className="muted">0</span>}</td>
                  <td className="num">{x.removed ? `−${x.removed.toLocaleString()}` : <span className="muted">0</span>}</td>
                  <td className="num">{x.typed ? x.typed.toLocaleString() : <span className="muted">0</span>}</td>
                  <td className="num">{x.breaks ? <strong>{x.breaks.toLocaleString()}</strong> : <span className="muted">0</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {pick && <p className="small"><button type="button" className="link-btn" onClick={() => setPick("")}>Show every object</button></p>}
      </section>

      <section aria-labelledby="sc-removed-h">
        <h3 id="sc-removed-h">Removed fields <span className="muted">({shown.removed.length.toLocaleString()})</span></h3>
        <DataTable rows={shown.removed} rowKey={(c) => `${c.holder.key}|${c.field}`} csvName="delvecat-fields-removed.csv" limit={100}
          empty={<p className="muted">No field removed.</p>}
          columns={[
            ...holderCols, field,
            { label: "From", value: (c) => (c.origin === "configuration" ? "configuration" : c.origin === "sample" ? "sampled events" : "not known") },
            { label: "Impact", value: (c) => removedMark(c), render: (c) => {
              const mark = removedMark(c);
              return <>{mark && <span className={`badge schema-mark${c.firm && c.readers?.length ? " badge-warn" : ""}`}>{mark}</span>}{c.firm && c.readers && <Readers list={c.readers} />}{!c.firm && c.readers?.length ? <span className="muted small"> read by {c.readers.length.toLocaleString()}</span> : null}</>;
            } },
            { label: "Readers", value: (c) => c.readers?.length ?? 0, csv: (c) => (c.readers ?? []).map((e) => e.displayName ?? e.name).join("; ") },
            ...stackCol,
          ]} />
      </section>

      <section aria-labelledby="sc-added-h">
        <h3 id="sc-added-h">Added fields <span className="muted">({shown.added.length.toLocaleString()})</span></h3>
        <DataTable rows={shown.added} rowKey={(c) => `${c.holder.key}|${c.field}`} csvName="delvecat-fields-added.csv" limit={100}
          empty={<p className="muted">No field added.</p>}
          columns={[
            ...holderCols, field,
            { label: "Field type", value: (c) => c.after ?? "" },
            { label: "Mark", value: (c) => (c.spread ? "sensitive field spread" : c.sensitive ? "sensitive" : ""), render: (c) => (c.spread ? <span className="badge badge-warn schema-mark" title="A field classified as sensitive, in an object none of whose other fields was">sensitive field spread</span> : c.sensitive ? <span className="badge schema-mark">sensitive</span> : null) },
            ...stackCol,
          ]} />
      </section>

      <section aria-labelledby="sc-typed-h">
        <h3 id="sc-typed-h">Type changes <span className="muted">({shown.typed.length.toLocaleString()})</span></h3>
        <DataTable rows={shown.typed} rowKey={(c) => `${c.holder.key}|${c.field}`} csvName="delvecat-field-types.csv" limit={100}
          empty={<p className="muted">No field changed type.</p>}
          columns={[
            ...holderCols, field,
            { label: "Before", value: (c) => c.before ?? "" },
            { label: "After", value: (c) => c.after ?? "" },
            ...stackCol,
          ]} />
      </section>
    </div>
  );
}
