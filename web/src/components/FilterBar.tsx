import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";

/**
 * One filter bar for every list (R-43): each control has a visible label (so its meaning
 * stays once a value is chosen), a chosen control is marked, and a line under the bar says
 * how many are shown and lists each filter in force as a chip that removes it, with Clear
 * all. On a phone the controls fold behind "Filters (n)"; the chips stay in view.
 */
export type FilterField =
  | { kind: "select"; key: string; label: string; value: string; options: [string, string][]; allLabel?: string; onChange: (value: string) => void }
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
        {count && <strong>{shown}</strong>}
        <button type="button" className="btn btn-small" aria-expanded={open} onClick={() => setOpen(!open)}>
          Filters{chips.length ? ` (${chips.length})` : ""} {open ? "▴" : "▾"}
        </button>
      </div>
      <div className={`fb-row${open ? " open" : ""}`}>
        {fields.map((f) => (
          <label key={f.key} className={`fb-field${f.kind === "search" ? " fb-search" : ""}${(f.kind !== "custom" && f.value) || (f.kind === "custom" && f.chip) ? " on" : ""}`}>
            <span className="fb-label">{f.label}</span>
            {f.kind === "select" && f.options.length > SELECT_MAX ? (
              <ManyPicker field={f} />
            ) : f.kind === "select" ? (
              <select value={f.value} onChange={(e) => f.onChange(e.target.value)}>
                <option value="">{f.allLabel ?? "All"}</option>
                {f.options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            ) : f.kind === "search" ? (
              <SearchInput value={f.value} placeholder={f.placeholder} onChange={f.onChange} />
            ) : f.node}
          </label>
        ))}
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
        {chips.length > 1 && onClearAll && <button type="button" className="link-btn fb-clear" onClick={onClearAll}>Clear all</button>}
      </div>
    </div>
  );
}

/** Past this many choices, a select would be thousands of elements (25,000 owners): a box
 * that finds one, suggesting the first matches, instead. */
export const SELECT_MAX = 300;
const SUGGEST = 50;

/** A choice among very many: type part of it; the first matches are suggested. A choice is
 * made when the text is one of them (picked, or typed in full and Enter or leaving the box);
 * emptying the box clears it. */
function ManyPicker({ field }: { field: Extract<FilterField, { kind: "select" }> }) {
  const id = useId();
  const labelOf = (v: string) => (v ? field.options.find(([x]) => x === v)?.[1] ?? v : "");
  const [text, setText] = useState(() => labelOf(field.value));
  useEffect(() => setText(labelOf(field.value)), [field.value]); // eslint-disable-line react-hooks/exhaustive-deps
  const needle = text.trim().toLowerCase();
  const matches = useMemo(() => {
    const out: [string, string][] = [];
    for (const o of field.options) {
      if (o[1].toLowerCase().includes(needle)) out.push(o);
      if (out.length >= SUGGEST) break;
    }
    return out;
  }, [field.options, needle]);
  const exact = (t: string) => {
    const want = t.trim().toLowerCase();
    return field.options.find(([, l]) => l.toLowerCase() === want);
  };
  const commit = (t: string) => {
    if (!t.trim()) { if (field.value) field.onChange(""); return; }
    const hit = exact(t);
    if (hit) { if (hit[0] !== field.value) field.onChange(hit[0]); setText(hit[1]); } else setText(labelOf(field.value));
  };
  return (
    <>
      <input type="search" list={id} value={text} placeholder={`${field.allLabel ?? "All"} (${field.options.length.toLocaleString()}): type to find`}
        onChange={(e) => {
          const v = e.target.value;
          setText(v);
          // Picked from the suggestions (the whole text is one of them), or emptied.
          const hit = field.options.find(([, l]) => l === v);
          if (hit) field.onChange(hit[0]);
          else if (!v) field.onChange("");
        }}
        onKeyDown={(e) => { if (e.key === "Enter") commit(text); }}
        onBlur={() => commit(text)} />
      <datalist id={id}>{matches.map(([v, l]) => <option key={v} value={l} />)}</datalist>
    </>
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
