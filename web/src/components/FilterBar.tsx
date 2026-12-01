import { useState, type ReactNode } from "react";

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

export function FilterBar({ fields, chips: more = [], count, onClearAll, extra, label = "Filters" }: FilterBarProps) {
  const [open, setOpen] = useState(false);
  const chips = [...more, ...chipsOf(fields)];
  const noun = (n: number) => (n === 1 || !count?.nouns ? count?.noun : count.nouns);
  return (
    <div className="filter-bar" role="search" aria-label={label}>
      <div className="fb-toggle">
        {count && <strong>{count.shown === count.total ? `${count.total.toLocaleString()} ${noun(count.total)}` : `${count.shown.toLocaleString()} of ${count.total.toLocaleString()} ${noun(count.total)}`}</strong>}
        <button type="button" className="btn btn-small" aria-expanded={open} onClick={() => setOpen(!open)}>
          Filters{chips.length ? ` (${chips.length})` : ""} {open ? "▴" : "▾"}
        </button>
      </div>
      <div className={`fb-row${open ? " open" : ""}`}>
        {fields.map((f) => (
          <label key={f.key} className={`fb-field${f.kind === "search" ? " fb-search" : ""}${(f.kind !== "custom" && f.value) || (f.kind === "custom" && f.chip) ? " on" : ""}`}>
            <span className="fb-label">{f.label}</span>
            {f.kind === "select" ? (
              <select value={f.value} onChange={(e) => f.onChange(e.target.value)}>
                <option value="">{f.allLabel ?? "All"}</option>
                {f.options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            ) : f.kind === "search" ? (
              <input type="search" value={f.value} placeholder={f.placeholder} onChange={(e) => f.onChange(e.target.value)} />
            ) : f.node}
          </label>
        ))}
        {extra}
      </div>
      {(chips.length > 0 || count) && (
        <div className="fb-chips" aria-live="polite">
          {count && <span className="fb-count">{count.shown === count.total ? `${count.total.toLocaleString()} ${noun(count.total)}` : `${count.shown.toLocaleString()} of ${count.total.toLocaleString()} ${noun(count.total)}`}</span>}
          {chips.map((c) => (
            <span key={c.key} className="fb-chip">
              {c.label}: <b>{c.value}</b>
              <button type="button" aria-label={`Remove the filter ${c.label}: ${c.value}`} onClick={c.onRemove}>×</button>
            </span>
          ))}
          {chips.length > 1 && onClearAll && <button type="button" className="link-btn fb-clear" onClick={onClearAll}>Clear all</button>}
        </div>
      )}
    </div>
  );
}
