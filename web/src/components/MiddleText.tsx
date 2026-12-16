import { useState } from "react";
import { usePrinting } from "../lib/printing";

const KEEP_START = 56;
const KEEP_END = 40;

/** A long id cut in the middle ("start…end"), where both ends say the most; "Show whole"
 * puts it back. Short text, and printed pages, show it whole. */
export function MiddleText({ text, max = 110 }: { text: string; max?: number }) {
  const [whole, setWhole] = useState(false);
  const printing = usePrinting();
  if (text.length <= max || printing) return <code>{text}</code>;
  return (
    <>
      {whole ? <code>{text}</code>
        : <code title={text} aria-label={text}>{text.slice(0, KEEP_START)}<span aria-hidden="true">…</span>{text.slice(-KEEP_END)}</code>}
      {" "}<button type="button" className="clamp-toggle link-btn small" aria-expanded={whole} onClick={() => setWhole(!whole)}>
        {whole ? "Shorten" : "Show whole"}
      </button>
    </>
  );
}
