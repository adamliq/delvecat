import { StackTag } from "../components/StackTag";
import { FILTER } from "../lib/filterLabels";
import { byLabel } from "../lib/alpha";
import { useMemo, type ReactNode } from "react";
import { DataTable } from "../components/DataTable";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { holders, isHighRisk } from "../lib/capabilities";
import { useCatalog } from "../lib/CatalogContext";
import { access, effectiveClassifications, HOW_LABEL, isExposedToEveryone, matchesClass, reachesAnyOf, readsClassified, sensitiveAccess, sensitiveStores } from "../lib/governance";
import { plural, typeLabel } from "../lib/labels";
import { owners } from "../lib/annotate";
import { entityPath } from "../lib/routes";
import { useHistoryParams } from "../lib/urlState";
import { StatTile, StatTiles } from "../components/StatTile";
import { inOrder } from "../lib/order";

function Name({ e }: { e?: Entity }) {
  if (!e) return null;
  return <><Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link><StackTag instance={e.instance} /></>;
}


const MATRIX_STORES = 40;
const MATRIX_ROLES = 60;
const FEW = 8;

/** The first few of a long list of names, then "and N more". */
function Few({ ids, render }: { ids: string[]; render: (id: string) => ReactNode }) {
  return (
    <>
      {ids.slice(0, FEW).map((id, i) => <span key={id}>{i > 0 && ", "}{render(id)}</span>)}
      {ids.length > FEW && <span className="muted small"> and {ids.length - FEW} more</span>}
    </>
  );
}

const schedRuns = (e: Entity): number => Number((e.usage?.scheduler as { total?: number } | undefined)?.total ?? 0);

/** Roles allowed to run (read) an object, or its sharing when that says more. */
function runners(e: Entity): string {
  const read = (e.permissions as { read?: string[] } | undefined)?.read ?? [];
  if (read.includes("*")) return "every role";
  if (read.length) return read.join(", ");
  return e.sharing === "user" ? `only ${e.owner ?? "its owner"}` : "";
}

/** High-risk capabilities and who holds them. */
function RiskyCapabilities() {
  const { catalog } = useCatalog();
  const rows = useMemo(() => catalog.ofType("capability").filter(isHighRisk).map((c) => ({ c, h: holders(catalog, c) }))
    .filter((r) => r.h.direct.length + r.h.inherited.length > 0)
    .sort((a, b) => b.h.users.length - a.h.users.length || inOrder(a.c.name, b.c.name)), [catalog]);
  if (!rows.length) return null;
  return (
    <section>
      <h2>High-risk capabilities <span className="muted">({rows.length})</span></h2>
      <p className="muted small">Capabilities that change who may do what, read secrets, run code, delete data or change the platform, and the roles and users holding them.</p>
      <DataTable
        rows={rows}
        rowKey={(r) => r.c.id}
        csvName="delvecat-high-risk-capabilities.csv"
        columns={[
          { label: "Capability", value: (r) => r.c.name, render: (r) => <><Link to={entityPath(r.c.id)}><code>{r.c.name}</code></Link><StackTag instance={r.c.instance} /></> },
          { label: "Lets a user", value: (r) => r.c.description ?? "" },
          { label: "Roles", value: (r) => r.h.direct.length + r.h.inherited.length, render: (r) => (
            <>{[...r.h.direct, ...r.h.inherited].slice(0, 6).map((x, i) => <span key={x.id}>{i > 0 && ", "}<Link to={entityPath(x.id)}>{x.name}</Link></span>)}{r.h.direct.length + r.h.inherited.length > 6 ? " …" : ""}</>
          ) },
          { label: "Users", value: (r) => r.h.users.length },
          ...(catalog.bundle.instances.length > 1 ? [{ label: "Stack", value: (r: (typeof rows)[number]) => r.c.instance }] : []),
        ]}
      />
    </section>
  );
}

const BYPASS_CAPS = ["run_commands_ignoring_field_filter", "edit_fields_filter_exemption"];

/** Roles that see past field filters: exempted by a filter, or holding a capability that
 * ignores or grants exemptions. */
function FieldFilterBypass() {
  const { catalog } = useCatalog();
  const rows = useMemo(() => {
    const by = new Map<string, { role: Entity; why: Set<string> }>();
    const add = (role: Entity | undefined, why: string) => {
      if (!role) return;
      const r = by.get(role.id) ?? { role, why: new Set<string>() };
      r.why.add(why);
      by.set(role.id, r);
    };
    for (const f of catalog.ofType("fieldFilter")) {
      const p = (f.properties ?? {}) as { field?: string; roleExemptions?: string[] };
      for (const name of p.roleExemptions ?? []) add(catalog.findOne(f.instance, "role", name), `exempt from the ${p.field ?? f.name} filter`);
    }
    for (const c of catalog.ofType("capability")) {
      if (!BYPASS_CAPS.includes(c.name)) continue;
      const h = holders(catalog, c);
      for (const r of [...h.direct, ...h.inherited]) add(r, `holds ${c.name}`);
    }
    return [...by.values()].sort((a, b) => inOrder(a.role.name, b.role.name));
  }, [catalog]);
  if (!catalog.ofType("fieldFilter").length) return null;
  return (
    <section>
      <h2>Roles that can bypass field filters <span className="muted">({rows.length})</span></h2>
      <p className="muted small">Field filters hide or hash sensitive fields at search time. These roles see past them: a filter exempts them, or they hold run_commands_ignoring_field_filter or edit_fields_filter_exemption.</p>
      {rows.length ? (
        <ul className="plain-list">
          {rows.map((r) => <li key={r.role.id}><Link to={entityPath(r.role.id)}>{r.role.name}</Link><StackTag instance={r.role.instance} /> <span className="muted small">{[...r.why].join("; ")}</span></li>)}
        </ul>
      ) : <p className="muted small">None: no role is exempted or holds those capabilities.</p>}
    </section>
  );
}

export function GovernancePage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useHistoryParams();
  const filter = params.get("classification") ?? "";
  const userFilter = params.get("user") ?? "";
  const byId = catalog.byId;

  const stores = useMemo(() => sensitiveStores(catalog.entities), [catalog]);
  const { classes, roots } = useMemo(() => {
    const classes = [...new Set(stores.flatMap((s) => effectiveClassifications(s).filter((c) => c.sensitive).map((c) => c.name)))].sort();
    return { classes, roots: [...new Set(classes.map((c) => c.split(".")[0]))] };
  }, [stores]);
  // A ?classification= no sensitive data here has (a link from another catalog or stack, a typo).
  const unknown = !!filter && !classes.some((c) => matchesClass(c, filter));
  // Everything that depends on the classification chosen: worked out again only when it changes.
  const view = useMemo(() => {
    const matching = stores.filter((s) => effectiveClassifications(s).some((c) => c.sensitive && matchesClass(c.name, filter)));
    const reachable = matching.filter((s) => access(s));
    const reachableIds = new Set(reachable.map((s) => s.id));
    const roles: Entity[] = [], users: Entity[] = [], groups: Entity[] = [], consumers: Entity[] = [];
    for (const e of catalog.entities) {
      if (e.type === "role" || e.type === "user" || e.type === "authGroup") {
        if (!reachesAnyOf(e, catalog, reachableIds)) continue;
        (e.type === "role" ? roles : e.type === "user" ? users : groups).push(e);
      }
      if (readsClassified(e).some((c) => matchesClass(c, filter))) consumers.push(e);
    }
    const everyone = matching.filter(isExposedToEveryone);
    const masked = matching.filter((s) => access(s)?.masked || effectiveClassifications(s).some((c) => c.maskedBy?.length));
    // Large estates: hundreds of roles and stores. The matrix keeps the most-reached stores
    // and the widest-reaching roles; lists show the first few names.
    const accessOf = new Map(roles.map((r) => [r.id, new Map(sensitiveAccess(r).map((a) => [a.id, a]))]));
    // How many roles reach each store, counted once (not in every comparison of the sort).
    const reachCount = new Map<string, number>();
    if (reachable.length > MATRIX_STORES) {
      for (const r of roles) for (const id of accessOf.get(r.id)!.keys()) reachCount.set(id, (reachCount.get(id) ?? 0) + 1);
    }
    const reach = (s: Entity) => reachCount.get(s.id) ?? 0;
    const matrixStores = reachable.length > MATRIX_STORES ? [...reachable].sort((a, b) => reach(b) - reach(a)).slice(0, MATRIX_STORES) : reachable;
    return { matching, reachable, reachableIds, roles, users, groups, everyone, masked, consumers, accessOf, matrixStores };
  }, [catalog, stores, filter]);
  const { matching, reachable, reachableIds, roles, users, groups, everyone, masked, consumers, accessOf, matrixStores } = view;
  // The roles in the matrix: those of the user chosen, if any, widest-reaching first.
  const { userRoleCount, matrixRoles } = useMemo(() => {
    const userRoles = userFilter
      ? new Set(catalog.edgesFrom(userFilter).filter((x) => x.type === "memberOf").map((x) => x.to))
      : undefined;
    const pool = roles.filter((r) => !userRoles || userRoles.has(r.id));
    const matrixRoles = pool.sort((a, b) => accessOf.get(b.id)!.size - accessOf.get(a.id)!.size || inOrder(a.name, b.name)).slice(0, MATRIX_ROLES)
      .sort((a, b) => inOrder(a.name, b.name));
    return { userRoleCount: pool.length, matrixRoles };
  }, [catalog, roles, accessOf, userFilter]);
  // The user of ?user=, which may not be in this catalog (another stack chosen, or gone since).
  const selectedUser = userFilter ? byId.get(userFilter) : undefined;
  // The same user can be on several stacks: each choice says which.
  const userLabel = (u: Entity) => catalog.bundle.instances.length > 1
    ? `${u.displayName ?? u.name} (${catalog.bundle.instances.find((i) => i.id === u.instance)?.name ?? u.instance})`
    : u.displayName ?? u.name;
  const taxonomy = catalog.bundle.classifications ?? [];

  if (!stores.length) {
    return (
      <div className="stack">
        <h1>Governance</h1>
        <p className="muted">No sensitive classifications in this bundle. Classify fields, sourcetypes, indexes or lookups in <code>annotations/</code> (for example <code>classifications: [PII.Email]</code>) to see who can reach them.</p>
        <RiskyCapabilities />
      <FieldFilterBypass />
      </div>
    );
  }
  const setFilter = (v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set("classification", v);
    else next.delete("classification");
    setParams(next);
  };
  const storesShown = matrixStores.length < reachable.length
    ? `the ${matrixStores.length} most-reached data stores (of ${reachable.length})`
    : `all ${plural(reachable.length, "data store")}`;
  const rolesShown = userFilter
    ? (matrixRoles.length < userRoleCount ? `the ${matrixRoles.length} of this user's ${userRoleCount} roles that reach the most` : `this user's ${plural(userRoleCount, "role")}`)
    : (matrixRoles.length < roles.length ? `the ${matrixRoles.length} roles that reach the most (of ${roles.length})` : `all ${plural(roles.length, "role")}`);
  const cell = (role: Entity, store: Entity) => {
    const a = accessOf.get(role.id)?.get(store.id);
    if (!a) return <span className="muted"><span aria-hidden="true">·</span><span className="visually-hidden">no access</span></span>;
    return a.how === "read" ? <span title="Read permission on the object">✓ read</span>
      : a.filtered ? <span title="Search access limited by the role's search filter">◐ filtered</span>
      : <span title="Can search this index">✓ search</span>;
  };

  return (
    <div className="stack">
      <div>
        <h1>Governance</h1>
        <p className="lede">Where sensitive data lives, how it spreads through lineage, and who can reach it.</p>
      </div>

      <section className="question">
        <label className="sort">
          Who can see
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="">any sensitive data</option>
            {unknown && <option value={filter}>{filter} (not in this catalog)</option>}
            {byLabel(roots, String).map((r) => <option key={r} value={r}>{r} (any)</option>)}
            {byLabel(classes.filter((c) => !roots.includes(c)), String).map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </label>
        {unknown && (
          <p className="notice" role="status">
            No sensitive data in this catalog is classified <code>{filter}</code>, so nothing below matches.{" "}
            <button type="button" className="link-btn" onClick={() => setFilter("")}>Show any sensitive data</button>
          </p>
        )}
        <StatTiles label="Access to sensitive data">
          <StatTile value={matching.length.toLocaleString()} label="sensitive data stores" />
          <StatTile value={roles.length.toLocaleString()} label="roles can reach them" />
          <StatTile value={users.length.toLocaleString()} label="users can reach them" />
          {groups.length > 0 && <StatTile value={groups.length.toLocaleString()} label="identity groups (SAML, LDAP) can reach them" />}
          <StatTile value={everyone.length.toLocaleString()} label="readable by every role" severity={everyone.length ? "warning" : undefined} />
          {masked.length > 0 && <StatTile value={masked.length.toLocaleString()} label="masked by field filters" />}
        </StatTiles>
      </section>

      {everyone.length > 0 && (
        <section className="notice">
          <h2>Exposed to every role</h2>
          <ul className="plain-list">
            {everyone.map((s) => (
              <li key={s.id}><span className="muted rel-type">{typeLabel(s.type)}</span> <Name e={s} />{" "}
                <span className="muted small">{effectiveClassifications(s).filter((c) => c.sensitive).map((c) => c.name).join(", ")} · read permission is <code>*</code> or a default role can search it</span></li>
            ))}
          </ul>
        </section>
      )}

      <RiskyCapabilities />
      <FieldFilterBypass />

      <section>
        <h2>Sensitive data and who can reach it</h2>
        <DataTable
          rows={matching}
          rowKey={(s) => s.id}
          csvName="delvecat-sensitive-data-access.csv"
          columns={[
            { label: "Data", value: (s) => s.displayName ?? s.name, render: (s) => <><span className="muted rel-type">{typeLabel(s.type)}</span> <Name e={s} /></> },
            { label: "Classification", value: (s) => effectiveClassifications(s).filter((c) => c.sensitive && matchesClass(c.name, filter)).map((c) => c.name).join(", "),
              render: (s) => effectiveClassifications(s).filter((c) => c.sensitive && matchesClass(c.name, filter)).map((c) => (
                <div key={c.name}>{c.name} <span className="muted small">{HOW_LABEL[c.how]}{c.via && byId.get(c.via) ? <> (<Name e={byId.get(c.via)} />)</> : null}{c.columns?.length ? <> · in <code>{c.columns.join(", ")}</code></> : null}</span></div>
              )) },
            { label: "Roles", value: (s) => access(s)?.roles.length ?? -1, render: (s) => {
              const a = access(s);
              return a ? <Few ids={a.roles} render={(r) => <><Name e={byId.get(r)} />{a.filteredRoles.includes(r) && <span className="muted small"> (filtered)</span>}</>} /> : <span className="muted">no role (sourcetype or table)</span>;
            } },
            { label: "Users", value: (s) => access(s)?.users.length ?? -1, render: (s) => {
              const a = access(s);
              return a ? (a.users.length ? <Few ids={a.users} render={(u) => <Name e={byId.get(u)} />} /> : <span className="muted">none</span>) : "—";
            } },
          ]}
        />
      </section>

      {roles.length > 0 && reachable.length > 0 && (
        <section>
          <h2>Role access matrix</h2>
          {(matrixStores.length < reachable.length || matrixRoles.length < userRoleCount) && (
            <p className="muted small">Showing {storesShown} and {rolesShown}. Filter by classification above to narrow it.</p>
          )}
          <label className="sort">
            Roles of user
            <select value={userFilter} onChange={(e) => { const next = new URLSearchParams(params); if (e.target.value) next.set("user", e.target.value); else next.delete("user"); setParams(next); }}>
              <option value="">{FILTER.role.all}</option>
              {byLabel(users, userLabel).map((u) => <option key={u.id} value={u.id}>{userLabel(u)}</option>)}
              {userFilter && !users.some((u) => u.id === userFilter) && (
                <option value={userFilter}>{selectedUser ? userLabel(selectedUser) : `${userFilter} (not in this catalog)`}</option>
              )}
            </select>
          </label>
          {userFilter && (selectedUser
            ? <p className="small">{userLabel(selectedUser)} reaches {sensitiveAccess(selectedUser, catalog).filter((a) => reachableIds.has(a.id)).length} of these data stores through {plural(matrixRoles.length, "role")} (imported roles included in the access).</p>
            : <p className="small">User <code>{userFilter}</code> is not in this catalog. Choose <em>Every role</em> or another user.</p>)}
          <p className="muted small">✓ search: the role can search the index (including access inherited from imported roles). ◐ filtered: a search filter limits which events it sees. ✓ read: read permission on a lookup or collection.</p>
          <div className="table-wrap">
            <table className="mini-table matrix"><caption className="visually-hidden">Roles by the sensitive data stores they reach</caption>
              <thead><tr><th>Role</th>{matrixStores.map((s) => <th key={s.id} title={s.id}>{s.displayName ?? s.name}</th>)}</tr></thead>
              <tbody>
                {matrixRoles.map((r) => (
                  <tr key={r.id}><td><Name e={r} /></td>{matrixStores.map((s) => <td key={s.id}>{cell(r, s)}</td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {consumers.length > 0 && (
        <section>
          <h2>Searches and dashboards reading sensitive data</h2>
          <DataTable
            rows={consumers}
            rowKey={(c) => c.id}
            csvName="delvecat-sensitive-readers.csv"
            columns={[
              { label: "Object", value: (c) => c.displayName ?? c.name, render: (c) => <><span className="muted rel-type">{typeLabel(c.type)}</span> <Name e={c} /></> },
              { label: "Reads", value: (c) => readsClassified(c).filter((x) => matchesClass(x, filter)).join(", ") },
              { label: "App", value: (c) => c.app ?? "" },
              { label: "Owner", value: (c) => owners(c).join(", ") || c.owner || "" },
              { label: "Who can run it", value: (c) => runners(c), render: (c) => runners(c) || <span className="muted">—</span> },
              { label: "Used", value: (c) => (c.usage?.runs ?? 0) + (c.usage?.views ?? 0) + schedRuns(c), render: (c) => {
                const u = c.usage;
                const parts = [u?.runs ? plural(u.runs, "run") : "", schedRuns(c) ? plural(schedRuns(c), "scheduled run") : "", u?.views ? plural(u.views, "view") : ""].filter(Boolean);
                return parts.join(", ") || <span className="muted">not in the window</span>;
              } },
            ]}
          />
        </section>
      )}

      {taxonomy.length > 0 && (
        <section>
          <h2>Classification taxonomy</h2>
          <dl className="glossary">
            {taxonomy.map((t) => (
              <div key={t.name} className="glossary-item">
                <dt>{t.name} <span className="muted small">{t.sensitive === false ? "not sensitive" : "sensitive"}{t.propagate === false ? " · not propagated" : ""}</span></dt>
                <dd>{t.description ?? ""}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}
    </div>
  );
}
