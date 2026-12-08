/** How far an import has got: a bar and "42% · writing the catalog (part 3 of 9)". Without a
 * percent (a step whose length is not known), the step only, with a moving bar. */
export function ImportProgress({ percent, stage }: { percent?: number; stage: string }) {
  const known = typeof percent === "number" && Number.isFinite(percent);
  const p = known ? Math.max(0, Math.min(100, Math.round(percent))) : undefined;
  return (
    <div className="import-progress" role="status" aria-live="polite">
      <progress max={100} value={p} aria-label={known ? `Import ${p}% done` : "Import in progress"} />
      <span className="small">{known ? <><strong>{p}%</strong> · {stage}</> : stage}</span>
    </div>
  );
}
