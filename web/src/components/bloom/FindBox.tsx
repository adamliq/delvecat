/** A search box with its matches listed under it, for the graph's "Start from" and "How is it
 * connected to" boxes: Down arrow moves into the list (Up and Down within it, Up from the top
 * back to the box), Enter in the box takes the first match, Escape or a click elsewhere closes
 * the list (Down or a click in the box opens it again), and a search that finds nothing says so. */
import { useDeferredValue, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";

export function FindBox<T extends { id: string }>({ value, onChange, matches, onPick, placeholder, label, listLabel, render, pending = false }: {
  value: string; onChange: (q: string) => void; matches: T[]; onPick: (m: T) => void;
  placeholder: string; label: string; listLabel: string; render: (m: T) => ReactNode;
  /** The matches are still those of an earlier search (a deferred search catching up). */
  pending?: boolean;
}) {
  const [open, setOpen] = useState(true);
  // Enter pressed while the matches catch up with what is typed: taken once they have.
  const enterQueued = useRef(false);
  const box = useRef<HTMLSpanElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const listId = useId();
  useEffect(() => {
    const onDown = (e: PointerEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("pointerdown", onDown);
    return () => document.removeEventListener("pointerdown", onDown);
  }, []);
  const options = () => [...(box.current?.querySelectorAll<HTMLButtonElement>("[role=option]") ?? [])];
  // The list goes away: the focus stays in the box rather than falling to the page.
  const pick = (m: T) => { setOpen(false); onPick(m); input.current?.focus(); };
  useEffect(() => {
    if (pending || !enterQueued.current) return;
    enterQueued.current = false;
    if (value.trim() && matches.length) pick(matches[0]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pending, matches]);
  const shown = open && value.trim() !== "";
  const onListKey = (e: React.KeyboardEvent) => {
    const os = options(), i = os.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "ArrowDown") { e.preventDefault(); os[Math.min(os.length - 1, i + 1)]?.focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); if (i <= 0) input.current?.focus(); else os[i - 1].focus(); }
    else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); setOpen(false); input.current?.focus(); }
  };
  return (
    <span className="bloom-find" ref={box}>
      <input ref={input} type="search" placeholder={placeholder} title={placeholder} value={value} aria-label={label}
        role="combobox" aria-expanded={shown && matches.length > 0} aria-controls={shown && matches.length > 0 ? listId : undefined} aria-autocomplete="list"
        // Not opened on focus: Escape in the list brings the focus back here, closed.
        onChange={(e) => { enterQueued.current = false; onChange(e.target.value); setOpen(true); }} onClick={() => setOpen(true)}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" && matches.length) {
            // Closed (after Escape): Down opens it again, on the first match.
            e.preventDefault();
            if (shown) options()[0]?.focus(); else { setOpen(true); requestAnimationFrame(() => options()[0]?.focus()); }
          }
          // Enter takes the first match of what is typed, never of an earlier search.
          else if (e.key === "Enter" && value.trim() && matches.length && !pending) { e.preventDefault(); pick(matches[0]); }
          else if (e.key === "Enter" && pending && value.trim()) { e.preventDefault(); enterQueued.current = true; }
          else if (e.key === "Escape") { e.stopPropagation(); if (shown) { e.preventDefault(); setOpen(false); } }
        }} />
      {shown && matches.length > 0 && (
        <ul id={listId} className="bloom-matches" role="listbox" aria-label={listLabel} onKeyDown={onListKey}>
          {matches.map((m) => (
            <li key={m.id} role="presentation">
              <button type="button" role="option" aria-selected={false} tabIndex={-1} onClick={() => pick(m)}>{render(m)}</button>
            </li>
          ))}
        </ul>
      )}
      {shown && !matches.length && !pending && <span className="bloom-matches bloom-nomatch muted small" role="status">{value.trim().length < 2 ? "Type two letters or more." : <>No object matches “{value.trim()}”.</>}</span>}
    </span>
  );
}

/** A FindBox that keeps what is typed to itself (typing redraws the box, not the page around
 * it) and looks for matches when there is time, so typing stays quick in a large catalog.
 * ``find`` should be stable (useCallback): it runs again whenever it changes. */
export function SearchBox<T extends { id: string }>({ find, onPick, ...rest }: {
  find: (q: string) => T[]; onPick: (m: T) => void;
  placeholder: string; label: string; listLabel: string; render: (m: T) => ReactNode;
}) {
  const [q, setQ] = useState("");
  const later = useDeferredValue(q);
  const matches = useMemo(() => find(later), [find, later]);
  return <FindBox {...rest} value={q} onChange={setQ} matches={matches} pending={q !== later} onPick={(m) => { setQ(""); onPick(m); }} />;
}
