/** How far something has got: a bar and "42% · what it is doing". Without a share (a step
 * whose length is not known), the step only, with a moving bar. ``share`` is 0 to 1. */
import type { ReactNode } from "react";

export function Progress({ share, stage, label, compact }: { share?: number; stage?: ReactNode; label: string; compact?: boolean }) {
  const known = typeof share === "number" && Number.isFinite(share);
  const p = known ? Math.max(0, Math.min(100, Math.floor(share * 100))) : undefined;
  return (
    <span className={`progress-line${compact ? " progress-compact" : ""}`} role="status" aria-live="polite">
      <progress max={100} value={p} aria-label={known ? `${label}: ${p}% done` : `${label}: in progress`} />
      {stage !== undefined && <span className="small">{known ? <><strong>{p}%</strong> · {stage}</> : stage}</span>}
    </span>
  );
}
