import { useEffect, useId, useMemo, useState } from "react";

/** Past this many choices, a select would be thousands of elements (25,000 owners, 9,000
 * schemas): a box that finds one, suggesting the first matches, instead. */
export const SELECT_MAX = 300;
const SUGGEST = 50;

/** A choice among very many: type part of it; the first matches are suggested. A choice is
 * made when the text is one of them (picked, or typed in full and Enter or leaving the box);
 * emptying the box clears it (when ``allLabel`` says there is an "all"). */
export function ManyPicker({ value, options, onChange, allLabel, ariaLabel }: {
  value: string;
  options: [string, string][];
  onChange: (value: string) => void;
  allLabel?: string;
  ariaLabel?: string;
}) {
  const id = useId();
  const labelOf = (v: string) => (v ? options.find(([x]) => x === v)?.[1] ?? v : "");
  const [text, setText] = useState(() => labelOf(value));
  useEffect(() => setText(labelOf(value)), [value]); // eslint-disable-line react-hooks/exhaustive-deps
  // Showing the current choice, unedited: suggest from all of them, not only that one.
  const needle = text === labelOf(value) ? "" : text.trim().toLowerCase();
  const matches = useMemo(() => {
    const out: [string, string][] = [];
    for (const o of options) {
      if (o[1].toLowerCase().includes(needle)) out.push(o);
      if (out.length >= SUGGEST) break;
    }
    return out;
  }, [options, needle]);
  const commit = (t: string) => {
    if (!t.trim()) {
      if (allLabel !== undefined && value) onChange("");
      else setText(labelOf(value));
      return;
    }
    const want = t.trim().toLowerCase();
    const hit = options.find(([, l]) => l.toLowerCase() === want);
    if (hit) { if (hit[0] !== value) onChange(hit[0]); setText(hit[1]); } else setText(labelOf(value));
  };
  return (
    <>
      <input type="search" list={id} value={text} aria-label={ariaLabel}
        placeholder={`${allLabel ?? "Choose"} (${options.length.toLocaleString()}): type to find`}
        onChange={(e) => {
          const v = e.target.value;
          setText(v);
          // Picked from the suggestions (the whole text is one of them), or emptied.
          const hit = options.find(([, l]) => l === v);
          if (hit) onChange(hit[0]);
          else if (!v && allLabel !== undefined) onChange("");
        }}
        onFocus={(e) => e.currentTarget.select()} // typing replaces the current choice
        onKeyDown={(e) => { if (e.key === "Enter") commit(text); }}
        onBlur={() => commit(text)} />
      <datalist id={id}>{matches.map(([v, l]) => <option key={v} value={l} />)}</datalist>
    </>
  );
}
