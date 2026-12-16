/** Roles (rows) by indexes (columns): who can search what, and whether a role grants it
 * itself or gets it from a role it imports (lib/accessMatrix.ts). Symbols as well as shades,
 * so the cells read without colour. */
import { useDeferredValue, useMemo, useState } from "react";
import { byLabel } from "../lib/alpha";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import { accessMatrix, filterMatrix, type Cell } from "../lib/accessMatrix";
import { entityPath } from "../lib/routes";

const MAX = 60;
const SYMBOL: Record<Cell, string> = { direct: "●", inherited: "○", denied: "×" };
const WORDS: Record<Cell, string> = { direct: "grants it itself", inherited: "gets it from a role it imports", denied: "denied (srchIndexesDisallowed)" };

export function AccessMatrix({ catalog, onPick }: { catalog: Catalog; onPick?: (id: string) => void }) {
  const stacks = useMemo(() => [...new Set(catalog.ofType("role").map((e) => e.instance))].sort(), [catalog]);
  const [picked, setStack] = useState(stacks[0] ?? "");
  // A stack chosen in another catalog (the scope changed): the first of this one.
  const stack = stacks.includes(picked) ? picked : stacks[0] ?? "";
  const [internal, setInternal] = useState(false);
  const [q, setQ] = useState("");
  // The cell last tapped or clicked, said in words under the table: on touch there is no hover title.
  const [said, setSaid] = useState<{ key: string; text: string } | null>(null);
  const m = useMemo(() => accessMatrix(catalog, stack || undefined), [catalog, stack]);
  // The box keeps up with typing; the matrix follows when it can.
  const needle = useDeferredValue(q.trim().toLowerCase());
  const { roles, indexes, counts } = useMemo(() => filterMatrix(m, needle, internal), [m, needle, internal]);
  const rs = roles.slice(0, MAX), ixs = indexes.slice(0, MAX);
  const count = (id: string) => counts.get(id) ?? 0;
  const name = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  return (
    <div className="access-matrix stack">
      <div className="topo-toolbar">
        {stacks.length > 1 && (
          <label className="fb-field"><span className="fb-label">Stack</span>
            <select value={stack} onChange={(e) => setStack(e.target.value)}>{byLabel(stacks, name).map((s) => <option key={s} value={s}>{name(s)}</option>)}</select>
          </label>
        )}
        <input type="search" placeholder="Role or index…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Show roles or indexes whose name contains" />
        <label className="sort"><input type="checkbox" checked={internal} onChange={(e) => setInternal(e.target.checked)} /> Internal indexes (_…)</label>
        <span className="muted small" role="status">
          {roles.length.toLocaleString()} roles × {indexes.length.toLocaleString()} indexes
          {(roles.length > MAX || indexes.length > MAX) && ` · the first ${MAX} of each shown (most access first): narrow with the search`}
        </span>
      </div>
      {!rs.length || !ixs.length ? <p className="muted">No role can search an index here{needle ? " that matches" : ""}.</p> : (
        <div className="access-scroll">
          <table className="access-table">
            <caption className="visually-hidden">Roles by the indexes they can search: ● grants it itself, ○ gets it from a role it imports, × denied</caption>
            <thead>
              <tr>
                <th scope="col" className="access-corner">Role <span className="muted">(indexes)</span></th>
                {ixs.map((ix) => <th key={ix.id} scope="col" className="access-col"><Link to={entityPath(ix.id)} title={ix.name}><span>{ix.name}</span></Link></th>)}
              </tr>
            </thead>
            <tbody>
              {rs.map((r) => (
                <tr key={r.id}>
                  <th scope="row" className="access-row">
                    {onPick ? <button type="button" className="link-btn" onClick={() => onPick(r.id)} title="Start the graph here">{r.name}</button> : <Link to={entityPath(r.id)}>{r.name}</Link>}
                    {" "}<span className="muted small">{count(r.id).toLocaleString()}</span>
                  </th>
                  {ixs.map((ix) => {
                    const c = m.cells.get(r.id)?.get(ix.id);
                    const via = c === "inherited" ? m.via.get(r.id)?.get(ix.id) ?? [] : [];
                    const title = c ? `${r.name} → ${ix.name}: ${WORDS[c]}${via.length ? ` (${via.join(", ")})` : ""}` : `${r.name} cannot search ${ix.name}`;
                    const key = `${r.id}|${ix.id}`;
                    return <td key={ix.id} className={`access-cell${c ? ` access-${c}` : ""}${said?.key === key ? " access-said" : ""}`} title={title} aria-label={title} onClick={() => setSaid({ key, text: title })}>{c ? SYMBOL[c] : ""}</td>;
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small access-said-line" role="status">{said?.text ?? ""}</p>
      <ul className="legend small" aria-label="Key">
        <li><span className="access-cell access-direct access-key">●</span> grants it itself (srchIndexesAllowed)</li>
        <li><span className="access-cell access-inherited access-key">○</span> gets it from a role it imports (hover or tap a cell for which)</li>
        <li><span className="access-cell access-denied access-key">×</span> denied (srchIndexesDisallowed)</li>
      </ul>
    </div>
  );
}
