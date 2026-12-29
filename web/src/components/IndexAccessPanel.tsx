import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { indexAccess, type RoleAccess } from "../lib/indexAccess";
import { entityPath } from "../lib/routes";
import { DataTable } from "./DataTable";

const HOW: Record<RoleAccess["how"], string> = {
  direct: "Grants it itself",
  inherited: "From a role it imports",
  denied: "Denied (srchIndexesDisallowed)",
};

/** Who can search this index: every index, not only those classified sensitive (their
 * Governance panel says more). Roles, the users holding them, and the roles denied it. */
export function IndexAccessPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const a = useMemo(() => (entity.type === "index" ? indexAccess(catalog, entity) : null), [catalog, entity]);
  if (!a) return null;
  const granted = a.roles.filter((r) => r.how !== "denied");
  const denied = a.roles.length - granted.length;
  const link = (e: Entity) => <Link key={e.id} to={entityPath(e.id)}>{e.name}</Link>;
  return (
    <section className="index-access">
      <h2>Access</h2>
      {!a.roles.length ? (
        <p className="muted small">No role in the catalog can search this index (or roles were not collected).</p>
      ) : (
        <>
          <p className="small">
            {granted.length.toLocaleString()} role{granted.length === 1 ? "" : "s"} and {a.users.length.toLocaleString()} user{a.users.length === 1 ? "" : "s"} can search it
            {denied ? <>; {denied.toLocaleString()} role{denied === 1 ? " is" : "s are"} denied it</> : null}.{" "}
            {a.deniedUsers.length ? (
              <>
                {a.deniedUsers.length.toLocaleString()} user{a.deniedUsers.length === 1 ? " holds" : "s hold"} a granting role but cannot search it, since another role they hold denies it (a denial wins):{" "}
                {a.deniedUsers.map((d, i) => <span key={d.user.id}>{i > 0 && ", "}{link(d.user)} <span className="muted">({d.roles.join(", ")})</span></span>)}.{" "}
              </>
            ) : null}
            <Link to={`/graph?view=access&astack=${encodeURIComponent(entity.instance)}&aq=${encodeURIComponent(entity.name)}`}>Open in the access matrix</Link>
          </p>
          <DataTable
            rows={a.roles}
            rowKey={(r) => r.role.id}
            csvName={`delvecat-access-${entity.name.replace(/[^\w.-]+/g, "_")}.csv`}
            label="Roles that can search this index"
            limit={20}
            columns={[
              { label: "Role", value: (r) => r.role.name, render: (r) => link(r.role) },
              { label: "Access", value: (r) => HOW[r.how] + (r.via.length ? ` (${r.via.join(", ")})` : ""), render: (r) => (
                <span className={r.how === "denied" ? "muted" : undefined}>{HOW[r.how]}{r.via.length ? <span className="muted small"> · {r.via.join(", ")}</span> : null}</span>
              ) },
              { label: "Search filter", value: (r) => (r.filtered ? "Yes" : ""), render: (r) => (r.filtered ? <span className="small">Yes: sees part of it</span> : null) },
              { label: "Users", value: (r) => r.users.map((u) => u.name).join(" "), render: (r) => (
                r.users.length ? <span className="small">{r.users.map((u, i) => <span key={u.id}>{i > 0 && ", "}{link(u)}</span>)}</span> : <span className="muted small">none</span>
              ) },
            ]}
          />
        </>
      )}
    </section>
  );
}
