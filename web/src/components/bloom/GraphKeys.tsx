/** The bloom graph's keys under the drawing (the types shown, and what its marks mean) and
 * the strip of a path found, over the drawing's foot. They hold no state of their own. */
import type { Dispatch, SetStateAction } from "react";
import type { Entity } from "../../generated/catalog";
import type { StageDef } from "../../lib/graphModel";
import { pluralTypeLabel, typeLabel } from "../../lib/labels";
import { typeCode } from "../../lib/typeCodes";
import { shortLabel } from "./limits";
import { Shape, type Node } from "./parts";

/** A type in the key: the type, how many are drawn (a bundle or a group counts its members),
 * and the stage it is drawn in. */
export type TypeKeyRow = [string, number, string];

/** The types drawn, most first; a type switched off keeps the place it had (``prev``: the
 * order last shown), so selecting it again puts it back where it was. ``stageOf``: the
 * stage of a type switched off that nothing drawn has now. */
export function typeKeyOf(list: Node[], hiddenTypes: Set<string>, stageOf: (type: string) => string, prev: string[]): TypeKeyRow[] {
  const m = new Map<string, TypeKeyRow>();
  for (const n of list) {
    const t = n.entity?.type ?? n.bundle?.type ?? n.cluster?.type;
    if (!t) continue;
    // A bundle or a group counts its members.
    const k = n.bundle ? n.bundle.members.length : n.cluster ? n.cluster.members.length : 1;
    const g = m.get(t);
    if (g) g[1] += k; else m.set(t, [t, k, n.stage]);
  }
  for (const t of hiddenTypes) if (!m.has(t)) m.set(t, [t, 0, stageOf(t)]);
  // Most first; a type switched off keeps its place, so selecting it again is where it was.
  const out = [...m.values()].filter(([t]) => !hiddenTypes.has(t)).sort((a, b) => b[1] - a[1]);
  const off = [...hiddenTypes].filter((t) => m.has(t)).sort((a, b) => (prev.indexOf(a) + 1 || 1e9) - (prev.indexOf(b) + 1 || 1e9));
  for (const t of off) { const i = prev.indexOf(t); out.splice(i < 0 ? out.length : Math.min(i, out.length), 0, m.get(t)!); }
  return out;
}

/** The types drawn, each a button that hides or shows its objects. */
export function TypeKey({ rows, hiddenTypes, setHiddenTypes, stageDef }: {
  rows: TypeKeyRow[]; hiddenTypes: Set<string>; setHiddenTypes: Dispatch<SetStateAction<Set<string>>>; stageDef: (id: string) => StageDef | undefined;
}) {
  if (!rows.length) return null;
  return (
    <ul className="bloom-type-key small" aria-label="Types shown (select one to hide or show it)">
      {rows.map(([t, n, st]) => {
        const off = hiddenTypes.has(t);
        return (
          <li key={t}>
            <button type="button" className={`bloom-type-chip${off ? " off" : ""}`} aria-pressed={!off}
              onClick={() => setHiddenTypes((h) => { const x = new Set(h); if (x.has(t)) x.delete(t); else x.add(t); return x; })}
              title={`${off ? "Show" : "Hide"} ${pluralTypeLabel(t as Entity["type"]).toLowerCase()}`}>
              <svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true">
                <Shape def={stageDef(st)} type={t} r={7} />
              </svg>
              <span className="bloom-key-mark" aria-hidden="true">{typeCode(t, typeLabel(t as Entity["type"]))}</span>
              {typeLabel(t as Entity["type"])} <span className="muted">{n.toLocaleString()}</span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

/** What the marks drawn mean: only those the graph shows now. */
export function GraphKey({ arrowNow, flowToggle, sameMachine, greyed, machines, sizeText, groups, badges, rings }: {
  /** What an arrow means, as the graph draws it now. */
  arrowNow?: string;
  flowToggle: boolean;
  /** Links between a machine's roles are drawn (or machines are grouped). */
  sameMachine: boolean;
  greyed: number;
  machines: number;
  sizeText?: string;
  groups: number;
  badges: number;
  /** Imported stacks drawn: each key, its name and its ring's dashes. */
  rings: [string, string, string | undefined][];
}) {
  return (
    <ul className="bloom-key small muted" aria-label="Key">
      <li><svg width="30" height="10" aria-hidden="true"><line x1="2" y1="5" x2="22" y2="5" className="bloom-link" markerEnd="url(#bloom-arrow)" /></svg> {arrowNow ?? "a link (hover it for the relationship)"}</li>
      {flowToggle && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={6} className="bloom-key-dot" /><circle className="bloom-unexpanded key" cx={5} cy={-5} r={3} /></svg> not expanded yet (shown on hover)</li>}
      {sameMachine && <li><svg width="30" height="10" aria-hidden="true"><line x1="2" y1="5" x2="28" y2="5" className="bloom-link same" /></svg> same machine: the names match (Splunk does not say so)</li>}
      {greyed > 0 && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={6} className="bloom-key-context" /></svg> greyed: hidden by a filter, kept to show the link</li>}
      {machines > 0 && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={7.5} className="bloom-machine-ring" /><circle r={4} className="bloom-key-dot" /></svg> M: a machine, its roles drawn as one</li>}
      {sizeText && <li><svg width="26" height="18" viewBox="-13 -9 26 18" aria-hidden="true"><circle cx={-8} r={3} className="bloom-key-dot" /><circle cx={4} r={7} className="bloom-key-dot" /></svg> size: {sizeText}</li>}
      {groups > 0 && <li><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={7} className="bloom-shape bloom-bundle" /></svg> a group of one type (open it to see them)</li>}
      {badges > 0 && <li><svg width="14" height="14" viewBox="-7 -7 14 14" aria-hidden="true" className="bloom-badge"><circle r={6} /><text textAnchor="middle" dy="3.5">?</text></svg> a name several machines have: not linked</li>}
      {rings.length > 0 && <li>No ring: built here</li>}
      {rings.map(([k, name, dashes]) => <li key={k}><svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true"><circle r={7.5} className="bloom-stack-ring" strokeDasharray={dashes} /></svg> imported from {name}</li>)}
    </ul>
  );
}

/** A path found: its objects in order, in a strip over the foot of the graph (select one to
 * see it). ``typeOf``: an object's type, where it is drawn. */
export function PathStrip({ ids, names, typeOf, selected, onSelect, onClear }: {
  ids: Set<string>; names: string[]; typeOf: (id: string) => string | undefined; selected?: string;
  onSelect: (id: string) => void; onClear: () => void;
}) {
  return (
    <ol className="bloom-path-strip small" aria-label="Path">
      {[...ids].map((id, i) => {
        const t = typeOf(id);
        return (
          <li key={id}>
            {i > 0 && <span aria-hidden="true" className="muted">→</span>}
            <button type="button" className={`bloom-path-step${selected === id ? " on" : ""}`} onClick={() => onSelect(id)}>
              {t && <svg className="type-mark" width="14" height="14" viewBox="-8 -8 16 16" aria-hidden="true"><Shape type={t} r={6} /></svg>}
              {shortLabel(names[i] ?? id, 24)}
            </button>
          </li>
        );
      })}
      <li><button type="button" className="link-btn" onClick={onClear} aria-label="Clear the path">×</button></li>
    </ol>
  );
}
