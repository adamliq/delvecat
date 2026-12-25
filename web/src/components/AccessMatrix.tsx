/** Roles (rows) by indexes (columns): who can search what, and whether a role grants it
 * itself or gets it from a role it imports (lib/accessMatrix.ts). Symbols as well as shades,
 * so the cells read without colour. */
import { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { byLabel } from "../lib/alpha";
import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import { accessMatrix, filterMatrix, type Cell } from "../lib/accessMatrix";
import { entityPath } from "../lib/routes";
import { flag, useUrlState } from "../lib/urlState";

const MAX = 60;
/** Typing pause after which the search goes into the address. */
const SEARCH_WAIT_MS = 300;
const SYMBOL: Record<Cell, string> = { direct: "●", inherited: "○", denied: "×" };
const WORDS: Record<Cell, string> = { direct: "grants it itself", inherited: "gets it from a role it imports", denied: "denied (srchIndexesDisallowed)" };

export function AccessMatrix({ catalog, onPick }: { catalog: Catalog; onPick?: (id: string) => void }) {
  const stacks = useMemo(() => [...new Set(catalog.ofType("role").map((e) => e.instance))].sort(), [catalog]);
  // Stack, search and internal indexes are kept in the address (astack, aq, ainternal), so Back
  // from the graph a role opened returns to the same matrix, and Copy link shares it.
  const [params, set] = useUrlState();
  const picked = params.get("astack") ?? "";
  // A stack chosen in another catalog (the scope changed), or none: the first of this one.
  const stack = stacks.includes(picked) ? picked : stacks[0] ?? "";
  const setStack = (s: string) => set({ astack: s === stacks[0] ? null : s });
  const internal = flag(params, "ainternal");
  const setInternal = (on: boolean) => set({ ainternal: on });
  // The box keeps what is typed itself and writes it to the address after a pause (or on
  // leaving the box); a change made elsewhere (Back) replaces the text.
  const urlQ = params.get("aq") ?? "";
  const [q, setQ] = useState(urlQ);
  const sent = useRef(urlQ);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => {
    if (urlQ === sent.current) return;
    sent.current = urlQ;
    clearTimeout(timer.current);
    setQ(urlQ);
  }, [urlQ]);
  useEffect(() => () => clearTimeout(timer.current), []);
  const sendQ = (v: string) => {
    clearTimeout(timer.current);
    if (v === sent.current) return;
    sent.current = v;
    set({ aq: v });
  };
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
        <input type="search" placeholder="Role or index…" value={q} aria-label="Show roles or indexes whose name contains"
          onChange={(e) => { const v = e.target.value; setQ(v); clearTimeout(timer.current); timer.current = setTimeout(() => sendQ(v), SEARCH_WAIT_MS); }}
          onKeyDown={(e) => { if (e.key === "Enter") sendQ(q); }} onBlur={() => sendQ(q)} />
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
