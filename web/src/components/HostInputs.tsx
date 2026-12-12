import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { hostInputs } from "../lib/hostInputs";
import { entityPath } from "../lib/routes";
import { DataTable } from "./DataTable";

const names = (es: Entity[]) => es.length
  ? es.map((e, i) => <span key={e.id}>{i > 0 && ", "}<Link to={entityPath(e.id)}>{e.name}</Link></span>)
  : <span className="muted">default</span>;

/** The path of a host's data: each input that collects it, with what it reads (full path or
 * port), the sourcetype it sets and the index it writes to. */
export function HostInputs({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const rows = useMemo(() => hostInputs(catalog, entity), [catalog, entity]);
  if (!rows.length) return null;
  const guessed = rows[0].how === "sourcetype";
  return (
    <section aria-labelledby="hi-h">
      <h2 id="hi-h">Inputs collecting it <span className="muted small">({rows.length.toLocaleString()})</span></h2>
      <p className="muted small">
        {guessed
          ? "No deployment record names this machine: these are the inputs writing a sourcetype and index it sends, so one of them likely collects it."
          : "Inputs in the apps deployed to this machine, with the path each reads, the sourcetype it sets and the index it writes to."}
      </p>
      <DataTable
        rows={rows}
        rowKey={(r) => r.input.id}
        csvName={`${entity.name}-inputs.csv`}
        columns={[
          { label: "Reads", value: (r) => r.path, render: (r) => <Link to={entityPath(r.input.id)}><code>{r.path}</code></Link> },
          { label: "Sourcetype", value: (r) => r.sourcetypes.map((x) => x.name).join(", "), render: (r) => names(r.sourcetypes) },
          { label: "Index", value: (r) => r.indexes.map((x) => x.name).join(", "), render: (r) => names(r.indexes) },
          ...(guessed ? [] : [{ label: "Deployed to", value: (r: (typeof rows)[number]) => r.via?.name ?? "", render: (r: (typeof rows)[number]) => r.via ? <Link to={entityPath(r.via.id)}>{r.via.displayName ?? r.via.name}</Link> : null }]),
        ]}
      />
    </section>
  );
}
