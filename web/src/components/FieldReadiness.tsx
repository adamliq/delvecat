import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { HOW_LABELS, type FieldHow } from "../lib/fieldLineage";
import { fieldReadiness, type FieldNeed, type FieldState } from "../lib/fieldReadiness";
import { entityPath } from "../lib/routes";
import { DataTable } from "./DataTable";

const names = (f: FieldNeed, s: FieldState) => f.bySourcetype.filter((b) => b.state === s).map((b) => b.sourcetype);

/** A detection's "Fields it needs": each field its search uses, and whether the sourcetypes
 * feeding it have that field. Data flowing is not enough when a field it filters on is never
 * extracted. */
export function FieldReadiness({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const r = useMemo(() => fieldReadiness(catalog, entity), [catalog, entity]);
  if (!r || !r.fields.length) return null;
  const list = (f: FieldNeed, s: FieldState) => names(f, s).map((st, i) => <span key={st.id}>{i > 0 && ", "}<Link to={entityPath(st.id)}>{st.name}</Link></span>);
  return (
    <>
      <h3>Fields it needs</h3>
      {!r.sourcetypes.length ? (
        <p className="muted small">No sourcetype in the catalog feeds it{r.source === "datamodel" ? " through its data model" : ""}, so its fields cannot be checked.</p>
      ) : (
        <>
          <p className="small">
            {r.fields.length.toLocaleString()} field{r.fields.length === 1 ? "" : "s"} against {r.sourcetypes.length.toLocaleString()} feeding sourcetype{r.sourcetypes.length === 1 ? "" : "s"}
            {r.source === "datamodel" ? " (of its data model)" : ""}.{" "}
            {r.lacking > 0
              ? <span className="status-label status-warning">! {r.lacking.toLocaleString()} missing where fields were sampled</span>
              : <span className="muted">None is missing where fields were sampled.</span>}
          </p>
          <DataTable
            rows={r.fields}
            rowKey={(f) => f.name}
            csvName={`delvecat-fields-needed-${entity.name.replace(/[^\w.-]+/g, "_")}.csv`}
            label="Fields the detection needs"
            limit={15}
            columns={[
              { label: "Field", value: (f) => f.name, render: (f) => <code>{f.name}</code> },
              { label: "Used to", value: (f) => f.how.map((h) => HOW_LABELS[h as FieldHow] ?? h).join(", ") },
              { label: "Lacking in", value: (f) => names(f, "lacking").map((s) => s.name).join(" "), render: (f) => (
                names(f, "lacking").length ? <span className="small"><span className="status-label status-warning">!</span> {list(f, "lacking")}</span> : null
              ) },
              { label: "Provided by", value: (f) => names(f, "provided").map((s) => s.name).join(" "), render: (f) => <span className="small">{list(f, "provided")}</span> },
              { label: "Not sampled", value: (f) => names(f, "unknown").map((s) => s.name).join(" "), render: (f) => <span className="small muted">{list(f, "unknown")}</span> },
            ]}
          />
          <p className="muted small"><em>Provided by</em>: sampled from its events or defined in props.conf; <em>lacking in</em>: fields were sampled from its events and this one was not among them; <em>not sampled</em>: no fields were sampled from it, so it cannot be told.</p>
        </>
      )}
    </>
  );
}
