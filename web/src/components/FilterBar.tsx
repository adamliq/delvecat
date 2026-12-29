import { useEffect, useRef, useState, type ReactNode } from "react";
import { sortOptions } from "../lib/alpha";
import { ManyPicker, SELECT_MAX } from "./ManyPicker";
import "./FilterBar.css";

export { SELECT_MAX };

/**
 * One filter bar for every list (R-43): each control has a visible label (so its meaning
 * stays once a value is chosen), a chosen control is marked, and a line under the bar says
 * how many are shown and lists each filter in force as a chip that removes it, with Clear
 * all. On a phone the controls fold behind "Filters (n)"; the chips stay in view.
 */
export type FilterField =
  /** Choices are shown in alphabetical order; ``ordered`` keeps the given order (a scale). */
  | { kind: "select"; key: string; label: string; value: string; options: [string, string][]; allLabel?: string; ordered?: boolean; onChange: (value: string) => void }
  | { kind: "search"; key: string; label: string; value: string; placeholder?: string; onChange: (value: string) => void }
  /** Any other control; ``chip`` is what the chip says while it is in force (none: no chip). */
  | { kind: "custom"; key: string; label: string; node: ReactNode; chip?: string; onClear?: () => void };

export interface FilterChip { key: string; label: string; value: string; onRemove: () => void }

export interface FilterBarProps {
  fields: FilterField[];
  /** Filters set elsewhere (tiles, a stage key) shown as chips too. */
  chips?: FilterChip[];
  /** "12 of 23 findings". */
  count?: { shown: number; total: number; noun: string; nouns?: string };
  onClearAll?: () => void;
  /** More controls after the fields (a toggle, a sort). */
  extra?: ReactNode;
  label?: string;
}

/** The chips a set of fields gives: one per field with a value. */
export function chipsOf(fields: FilterField[]): FilterChip[] {
  const out: FilterChip[] = [];
  for (const f of fields) {
    if (f.kind === "select" && f.value) out.push({ key: f.key, label: f.label, value: f.options.find(([v]) => v === f.value)?.[1] ?? f.value, onRemove: () => f.onChange("") });
    else if (f.kind === "search" && f.value.trim()) out.push({ key: f.key, label: f.label, value: f.value.trim(), onRemove: () => f.onChange("") });
    else if (f.kind === "custom" && f.chip && f.onClear) out.push({ key: f.key, label: f.label, value: f.chip, onRemove: f.onClear });
  }
  return out;
}

/** "12 of 23 findings", or "23 findings" when all are shown. */
export function countText(count: NonNullable<FilterBarProps["count"]>): string {
  const noun = count.total === 1 || !count.nouns ? count.noun : count.nouns;
  return count.shown === count.total
    ? `${count.total.toLocaleString()} ${noun}`
    : `${count.shown.toLocaleString()} of ${count.total.toLocaleString()} ${noun}`;
}

export function FilterBar({ fields, chips: more = [], count, onClearAll, extra, label = "Filters" }: FilterBarProps) {
  const [open, setOpen] = useState(false);
  const chips = [...more, ...chipsOf(fields)];
  const shown = count ? countText(count) : "";
  return (
    <div className="filter-bar" role="search" aria-label={label}>
      <div className="fb-toggle">
        {count && <strong role="status" aria-live="polite">{shown}</strong>}
        <button type="button" className="btn btn-small" aria-expanded={open} onClick={() => setOpen(!open)}>
          Filters{chips.length ? ` (${chips.length})` : ""} {open ? "▴" : "▾"}
        </button>
      </div>
      <div className={`fb-row${open ? " open" : ""}`}>
        {fields.map((field) => {
          const f = field.kind === "select" && !field.ordered ? { ...field, options: sortOptions(field.options) } : field;
          return (
          <label key={f.key} className={`fb-field${f.kind === "search" ? " fb-search" : ""}${(f.kind !== "custom" && f.value) || (f.kind === "custom" && f.chip) ? " on" : ""}`}>
            <span className="fb-label">{f.label}</span>
            {f.kind === "select" && f.options.length > SELECT_MAX ? (
              <ManyPicker value={f.value} options={f.options} allLabel={f.allLabel} onChange={f.onChange} />
            ) : f.kind === "select" ? (
              <select value={f.value} onChange={(e) => f.onChange(e.target.value)}>
                <option value="">{f.allLabel ?? "All"}</option>
                {f.options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            ) : f.kind === "search" ? (
              <SearchInput value={f.value} placeholder={f.placeholder} onChange={f.onChange} />
            ) : f.node}
          </label>
          );
        })}
        {extra}
      </div>
      {/* Always there (empty with no count and no filter), so changes to it are announced. */}
      <div className={chips.length > 0 || count ? "fb-chips" : "fb-live-empty"} aria-live="polite">
        {count && <span className="fb-count">{shown}</span>}
        {chips.map((c) => (
          <span key={c.key} className="fb-chip">
            {c.label}: <b>{c.value}</b>
            <button type="button" aria-label={`Remove the filter ${c.label}: ${c.value}`} onClick={c.onRemove}>×</button>
          </span>
        ))}
        {/* From one chip on: a filter set from a tile or a link is not always the chip's own
            control, and the same place to clear filters on every list is easier to find. */}
        {chips.length > 0 && onClearAll && <button type="button" className="link-btn fb-clear" onClick={onClearAll}>Clear all</button>}
      </div>
    </div>
  );
}

/** Typing pause after which the text filters the list. */
const SEARCH_WAIT_MS = 200;

/**
 * A search box that keeps what is typed itself and passes it on after a short pause (or
 * at once on Enter or leaving the box). Bound straight to the address, a list that takes
 * a moment to filter lost keystrokes: "python 2" arrived as "pton2". A change made
 * elsewhere (Clear all, a chip, Back) still replaces the text.
 */
function SearchInput({ value, placeholder, onChange }: { value: string; placeholder?: string; onChange: (value: string) => void }) {
  const [text, setText] = useState(value);
  const sent = useRef(value);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const latest = useRef(onChange);
  useEffect(() => { latest.current = onChange; });
  useEffect(() => {
    if (value === sent.current) return;
    sent.current = value;
    clearTimeout(timer.current);
    setText(value);
  }, [value]);
  useEffect(() => () => clearTimeout(timer.current), []);
  const send = (v: string) => {
    clearTimeout(timer.current);
    if (v === sent.current) return;
    sent.current = v;
    latest.current(v);
  };
  return (
    <input type="search" value={text} placeholder={placeholder}
      onChange={(e) => {
        const v = e.target.value;
        setText(v);
        clearTimeout(timer.current);
        timer.current = setTimeout(() => send(v), SEARCH_WAIT_MS);
      }}
      onKeyDown={(e) => { if (e.key === "Enter") send(text); }}
      onBlur={() => send(text)} />
  );
}
