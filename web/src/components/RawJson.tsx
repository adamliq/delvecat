import { useMemo, useState } from "react";
import type { Entity } from "../generated/catalog";
import { downloadText } from "../lib/health";

/** Characters of JSON shown before "Show all": a data model of hundreds of datasets is
 * megabytes, and putting all of it on the page took seconds. */
export const RAW_SHOWN = 200_000;

/** The object as JSON, the first part when it is long (all of it on asking, or as a file). */
export function RawJson({ entity }: { entity: Entity }) {
  const text = useMemo(() => JSON.stringify(entity, null, 2), [entity]);
  const [all, setAll] = useState(false);
  const long = text.length > RAW_SHOWN;
  const file = `${entity.type}-${entity.name}`.replace(/[^\w.-]+/g, "_").slice(0, 120) + ".json";
  return (
    <div className="stack">
      {long && (
        <p className="muted small actions">
          {all ? "All" : `The first ${RAW_SHOWN.toLocaleString()} of`} {text.length.toLocaleString()} characters.{" "}
          <button type="button" className="btn btn-small" onClick={() => setAll(!all)}>{all ? "Show the first part" : "Show all"}</button>{" "}
          <button type="button" className="btn btn-small" onClick={() => downloadText(file, text, "application/json")}>Download JSON</button>
        </p>
      )}
      <pre className="code raw" tabIndex={0} aria-label="This object as JSON">{long && !all ? `${text.slice(0, RAW_SHOWN)}\n…` : text}</pre>
    </div>
  );
}
