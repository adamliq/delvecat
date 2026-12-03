import { useDeferredValue, useMemo, useState, type ReactNode } from "react";
import type { Entity } from "../generated/catalog";

const displayName = (e: Entity) => e.displayName ?? e.name;
/** Shown once this many letters are typed. */
export const PICKER_MIN = 2;
const PICKER_MAX = 12;

/** Up to `max` of `pool` whose (lowercased) name contains `q`, in pool order. */
export function findMatches<T>(pool: readonly T[], names: readonly string[], q: string, max = PICKER_MAX): T[] {
  const out: T[] = [];
  if (q.length < PICKER_MIN) return out;
  for (let i = 0; i < pool.length && out.length < max; i++) if (names[i].includes(q)) out.push(pool[i]);
  return out;
}

/**
 * Find-as-you-type for one object of a large pool (indexes, sourcetypes, hosts): the box
 * shows the chosen object's name and follows it when the choice changes elsewhere (back,
 * forward, a link); typing drops the choice and lists matches as chips to pick from.
 * Names are lowercased once per pool and the matching is deferred, so typing stays quick
 * with a hundred thousand hosts.
 */
export function EntityPicker({ pool, chosen, onChoose, label, placeholder, nameOf = displayName, detail, noMatch }: {
  pool: Entity[];
  chosen?: Entity;
  onChoose: (id: string | undefined) => void;
  label: string;
  placeholder?: string;
  /** The name shown and matched (default: display name, else name). Keep it stable (not an inline function). */
  nameOf?: (e: Entity) => string;
  /** More on a match's chip (its type). */
  detail?: (e: Entity) => ReactNode;
  /** Said when nothing matches (default: nothing). */
  noMatch?: string;
}) {
  const [q, setQ] = useState(() => (chosen ? nameOf(chosen) : ""));
  // Follow the choice when it changes elsewhere. A choice dropped by typing keeps the text.
  const [synced, setSynced] = useState(() => ({ id: chosen?.id, name: chosen ? nameOf(chosen) : "" }));
  if (chosen?.id !== synced.id) {
    const name = chosen ? nameOf(chosen) : "";
    if (chosen || q === synced.name) setQ(name);
    setSynced({ id: chosen?.id, name });
  }
  const names = useMemo(() => pool.map((e) => nameOf(e).toLowerCase()), [pool, nameOf]);
  const wanted = useDeferredValue(chosen ? "" : q.trim().toLowerCase());
  const matches = useMemo(() => findMatches(pool, names, wanted), [pool, names, wanted]);
  return (
    <>
      <input type="search" placeholder={placeholder} value={q} aria-label={label}
        onChange={(e) => { setQ(e.target.value); if (chosen) onChoose(undefined); }} />
      {!chosen && matches.length > 0 && (
        <span className="chips">{matches.map((e) => (
          <button key={e.id} type="button" className="chip" onClick={() => { setQ(nameOf(e)); onChoose(e.id); }}>
            {nameOf(e)}{detail && <> <span className="muted small">{detail(e)}</span></>}
          </button>
        ))}</span>
      )}
      {noMatch && !chosen && wanted.length >= PICKER_MIN && !matches.length && <span className="muted small">{noMatch}</span>}
    </>
  );
}
