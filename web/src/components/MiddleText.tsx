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
        // Screen readers ignore a name on <code>: they read the whole id from hidden text instead.
        : <code title={text}><span aria-hidden="true">{text.slice(0, KEEP_START)}…{text.slice(-KEEP_END)}</span><span className="visually-hidden">{text}</span></code>}
      {" "}<button type="button" className="clamp-toggle link-btn small" aria-expanded={whole} onClick={() => setWhole(!whole)}>
        {whole ? "Shorten" : "Show whole"}
      </button>
    </>
  );
}
