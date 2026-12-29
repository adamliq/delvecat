import { DEFAULT_MAX_PARTS, DEFAULT_MAX_SIZE_MB, type CopyLimits } from "../lib/splunkBuild";

/** The size limits for copies read from the exchange index (maxparts=, maxsize=), folded
 * away: a report that says a copy is too large to read sends people here. Empty fields
 * mean the commands' defaults. */
export function CopyLimitsFields({ value, onChange }: { value: CopyLimits; onChange: (v: CopyLimits) => void }) {
  // An empty field is the default; anything else is kept as typed, so limitsProblem can say
  // what is wrong with it.
  const read = (text: string) => (text.trim() === "" ? undefined : Number(text));
  return (
    <details className="copy-limits">
      <summary className="small">Size limits for copies{value.maxParts !== undefined || value.maxSizeMb !== undefined ? " (set)" : ""}</summary>
      <p className="muted small">
        A copy larger than these is listed as too large and not read (they bound what anything that can forward to the index
        can make this search hold). Raise them only for a catalog you expect to be that large.
      </p>
      <label>Most parts
        <input type="number" min={1} max={1_000_000} step={1} value={value.maxParts ?? ""} placeholder={String(DEFAULT_MAX_PARTS)}
          onChange={(e) => onChange({ ...value, maxParts: read(e.target.value) })} />
      </label>
      <label>Most size, uncompressed (MB)
        <input type="number" min={1} max={100_000} step={1} value={value.maxSizeMb ?? ""} placeholder={String(DEFAULT_MAX_SIZE_MB)}
          onChange={(e) => onChange({ ...value, maxSizeMb: read(e.target.value) })} />
      </label>
    </details>
  );
}
