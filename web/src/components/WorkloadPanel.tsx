/**
 * Workload management on an object's page: a pool's weights and who names it, a rule's
 * predicate, action and schedule with what it names, and on a role, saved search,
 * correlation search or data model the pool it runs in and the rules that name it.
 */
import { Fragment } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { entityPath } from "../lib/routes";
import {
  hasPools, poolEntity, poolText, poolUsers, rulesForSearch, rulesNaming, ruleAction, ruleSchedule, workloadSettings,
} from "../lib/workload";

const MAX = 12;
const nameOf = (e: Entity) => e.displayName ?? e.name;
const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

function Links({ items }: { items: Entity[] }) {
  return (
    <>
      {items.slice(0, MAX).map((x, i) => <span key={x.id}>{i ? ", " : ""}<Link to={entityPath(x.id)}>{nameOf(x)}</Link></span>)}
      {items.length > MAX && <span className="muted"> and {(items.length - MAX).toLocaleString()} more</span>}
    </>
  );
}

/** Names, each linked to the object of that type on the stack where there is one. */
function Named({ catalog, instance, type, names }: { catalog: Catalog; instance: string; type: string; names: string[] }) {
  return (
    <>
      {names.map((n, i) => {
        const e = n.includes("*") ? undefined : catalog.findOne(instance, type, n);
        return <span key={n}>{i ? ", " : ""}{e ? <Link to={entityPath(e.id)}>{n}</Link> : <code>{n}</code>}</span>;
      })}
    </>
  );
}

function RuleList({ rules }: { rules: Entity[] }) {
  return (
    <ul className="plain-list">
      {rules.slice(0, MAX).map((r) => (
        <li key={r.id}><Link to={entityPath(r.id)}>{r.name}</Link> <span className="muted">· {ruleAction(r)}{r.disabled ? " · disabled" : ""}</span></li>
      ))}
      {rules.length > MAX && <li className="muted">and {rules.length - MAX} more</li>}
    </ul>
  );
}

export function WorkloadPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const inst = entity.instance;
  if (inst === undefined) return null;
  const instance = catalog.bundle.instances.find((i) => i.id === inst);
  const settings = workloadSettings(instance);
  if (entity.type === "workloadPool") {
    const p = props(entity);
    const users = poolUsers(catalog, entity), rules = rulesNaming(catalog, entity);
    const status = p.status && typeof p.status === "object" ? Object.entries(p.status as Record<string, unknown>).filter(([, v]) => typeof v === "number") : [];
    const enabled = p.managementEnabled ?? settings?.enabled;
    return (
      <section>
        <h2>Workload pool</h2>
        <dl className="facts">
          <dt>Pool</dt><dd>{poolText(entity, settings) || "no weights read"}</dd>
          {typeof p.categoryCpuWeight === "number" && <><dt>Its category</dt><dd>CPU {p.categoryCpuWeight} · memory {String(p.categoryMemWeight ?? "?")}</dd></>}
          {typeof enabled === "boolean" && <><dt>Workload management</dt><dd>{enabled ? "on" : <span className="status-label status-warning">! off: the pool limits nothing</span>}</dd></>}
          {status.length > 0 && <><dt>Status</dt><dd>{status.map(([k, v]) => `${k.replace(/_/g, " ")} ${Number(v).toLocaleString()}`).join(" · ")}</dd></>}
          <dt>Named by</dt><dd>{users.length ? <Links items={users} /> : <span className="muted">no search, role or data model sets this pool</span>}</dd>
          {rules.length > 0 && <><dt>Rules into it</dt><dd><RuleList rules={rules} /></dd></>}
        </dl>
      </section>
    );
  }
  if (entity.type === "workloadRule") {
    const p = props(entity);
    const pool = typeof p.pool === "string" ? catalog.findOne(inst, "workloadPool", p.pool) : undefined;
    const lists: [string, string, string][] = [["Roles", "role", "roles"], ["Apps", "app", "apps"], ["Indexes", "index", "indexes"]];
    return (
      <section>
        <h2>Workload rule</h2>
        <dl className="facts">
          {typeof p.order === "number" && <><dt>Order</dt><dd>{p.order} <span className="muted">(Splunk tries rules in this order; the first that matches wins)</span></dd></>}
          {typeof p.predicate === "string" && <><dt>Predicate</dt><dd><code>{p.predicate}</code></dd></>}
          <dt>Action</dt>
          <dd>
            {p.action === "abort" ? "Abort the search" : p.action === "alert" ? "Alert" : p.action === "move" ? "Move the search to " : "Place the search in "}
            {p.action !== "abort" && p.action !== "alert" && (pool ? <Link to={entityPath(pool.id)}>{pool.name}</Link> : <><code>{String(p.pool ?? "?")}</code>{hasPools(catalog, inst) && <span className="status-label status-warning"> ! not a pool on this stack</span>}</>)}
          </dd>
          <dt>Schedule</dt><dd>{ruleSchedule(entity)}</dd>
          {typeof p.runtime === "string" && <><dt>Runtime</dt><dd><code>runtime{p.runtime}</code></dd></>}
          {lists.map(([label, type, key]) => strs(p[key]).length > 0 && (
            <Fragment key={key}><dt>{label}</dt><dd><Named catalog={catalog} instance={inst} type={type} names={strs(p[key])} /></dd></Fragment>
          ))}
          {strs(p.users).length > 0 && <><dt>Users</dt><dd>{strs(p.users).join(", ")}</dd></>}
          {strs(p.searchTypes).length > 0 && <><dt>Search types</dt><dd>{strs(p.searchTypes).join(", ")}</dd></>}
          {strs(p.searchModes).length > 0 && <><dt>Search modes</dt><dd>{strs(p.searchModes).join(", ")}</dd></>}
          {strs(p.excludes).length > 0 && <><dt>Excludes</dt><dd>{strs(p.excludes).map((x) => <code key={x}>{x} </code>)}</dd></>}
        </dl>
      </section>
    );
  }
  const named = poolEntity(catalog, entity);
  const rules = entity.type === "role" ? rulesNaming(catalog, entity)
    : entity.type === "savedSearch" || entity.type === "correlationSearch" ? rulesForSearch(catalog, entity) : [];
  if (!named && !rules.length) return null;
  return (
    <section>
      <h2>Workload</h2>
      <dl className="facts">
        {named && (
          <>
            <dt>{entity.type === "role" ? "Default workload pool" : entity.type === "dataModel" ? "Acceleration's workload pool" : "Workload pool"}</dt>
            <dd>
              {named.pool ? <><Link to={entityPath(named.pool.id)}>{named.name}</Link> <span className="muted">· {poolText(named.pool, settings)}</span></>
                : <><code>{named.name}</code>{hasPools(catalog, inst) && <span className="status-label status-warning"> ! not a pool on this stack</span>}</>}
              {settings?.enabled === false && <span className="muted"> · workload management is off on this stack</span>}
            </dd>
          </>
        )}
        {rules.length > 0 && <><dt>{entity.type === "role" ? "Rules naming this role" : "Rules naming its app"}</dt><dd><RuleList rules={rules} /></dd></>}
      </dl>
    </section>
  );
}
