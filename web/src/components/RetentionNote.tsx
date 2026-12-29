import { useEffect, useState } from "react";
import { readRetention, retentionAdvice } from "../lib/indexRetention";

/** How long the exchange index keeps copies, compared with how often they come (see
 * indexRetention): shown under the last check, only when there is something to say. */
export function RetentionNote({ index, gaps, frozen: given }: { index: string; gaps: (number | undefined)[]; frozen?: number | null }) {
  const [frozen, setFrozen] = useState<number | null | undefined>(given);
  useEffect(() => {
    if (given !== undefined) return;
    let live = true;
    void readRetention(index).then((f) => { if (live) setFrozen(f); });
    return () => { live = false; };
  }, [index, given]);
  const advice = frozen === undefined ? null : retentionAdvice(index, frozen, gaps);
  if (!advice) return null;
  return <p className={`small ${advice.tone === "warning" ? "notice" : "muted"}`}>{advice.text}</p>;
}
