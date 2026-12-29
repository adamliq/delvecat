import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { typeLabel } from "../lib/labels";
import { countWords, ownedBy, type Owned } from "../lib/ownership";
import { entityPath } from "../lib/routes";
import { DataTable } from "./DataTable";

/** A user's page: what the user owns, grouped, and what stops if the account is removed
 * (its scheduled searches and detections are orphaned, its tokens stop working). */
export function OwnsPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const groups = useMemo(() => ownedBy(catalog, entity), [catalog, entity]);
  if (!groups.length) return null;
  const rows: Owned[] = groups.flatMap((g) => g.items);
  const stopping = rows.filter((r) => r.stops && r.kind !== "other");
  return (
    <section className="owns">
      <h2>Owns</h2>
      <p className="small">
        {rows.length.toLocaleString()} object{rows.length === 1 ? "" : "s"} on this stack:{" "}
        {countWords(groups.map((g) => ({ ...g, n: g.items.length })))}.
      </p>
      {stopping.length > 0 && (
        <p className="small">
          <span className="status-label status-warning">! If the account is removed</span>{" "}
          {countWords(groups.filter((g) => g.kind !== "other").map((g) => ({ ...g, n: g.items.filter((r) => r.stops).length })))} would stop:
          give {stopping.length === 1 ? "it" : "them"} another owner first (reassign knowledge objects in Splunk Web).
        </p>
      )}
      <DataTable
        rows={rows}
        rowKey={(r) => r.entity.id}
        csvName={`delvecat-owned-by-${entity.name.replace(/[^\w.-]+/g, "_")}.csv`}
        label={`Objects ${entity.name} owns`}
        limit={25}
        columns={[
          { label: "Object", value: (r) => r.entity.displayName ?? r.entity.name, render: (r) => <Link to={entityPath(r.entity.id)}>{r.entity.displayName ?? r.entity.name}</Link> },
          { label: "Type", value: (r) => (r.kind === "detection" ? "Detection" : typeLabel(r.entity.type)) },
          { label: "App", value: (r) => r.entity.app ?? "" },
          { label: "Sharing", value: (r) => r.entity.sharing ?? "" },
          { label: "Status", value: (r) => (r.entity.disabled ? "Disabled" : "Enabled") },
          { label: "If the account is removed", value: (r) => r.stops ?? "", render: (r) => (r.stops ? <span className={r.kind === "other" ? "small" : "status-label status-warning"}>{r.stops}</span> : <span className="muted small">keeps working</span>) },
        ]}
      />
    </section>
  );
}
