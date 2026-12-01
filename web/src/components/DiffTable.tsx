import type { DiffRow } from "../lib/changes";
import { listChange } from "../lib/changes";

/* Kept apart from the Changes page so that object pages (which show an object's history)
   do not load that whole page with the first screen. */
const show = (v: unknown) => (v === null || v === undefined ? <span className="muted">—</span> : typeof v === "string" ? v : JSON.stringify(v));
export const keyLabel = (k: string) => k.replace(/^properties\./, "");

/** Before and after, key by key. */
export function DiffTable({ rows }: { rows: DiffRow[] }) {
  return (
    <div className="table-wrap">
      <table className="mini-table diff-table">
        <thead><tr><th>What</th><th>Before</th><th>After</th></tr></thead>
        <tbody>
          {rows.map((r) => {
            // A list (capabilities, imported roles, indexes): what it lost and gained.
            const items = listChange(r);
            return (
              <tr key={r.key}>
                <td><code>{keyLabel(r.key)}</code></td>
                {items ? (
                  <>
                    <td className="diff-before">{items.removed.length ? <ListItems sign="−" items={items.removed} label="Removed" /> : <span className="muted">nothing removed</span>}</td>
                    <td className="diff-after">{items.added.length ? <ListItems sign="+" items={items.added} label="Added" /> : <span className="muted">nothing added</span>}</td>
                  </>
                ) : (
                  <>
                    <td className="diff-before">{show(r.before)}</td>
                    <td className="diff-after">{show(r.after)}</td>
                  </>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ListItems({ sign, items, label }: { sign: string; items: unknown[]; label: string }) {
  return (
    <ul className="diff-items" aria-label={label}>
      {items.map((x) => <li key={String(x)}><span aria-hidden="true">{sign} </span><code>{String(x)}</code></li>)}
    </ul>
  );
}

