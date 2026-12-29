import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { STATE_LABELS } from "../lib/coverage";
import { detectionValue } from "../lib/detectionValue";
import { entityPath } from "../lib/routes";
import { DataTable } from "./DataTable";
import { StackTag } from "./StackTag";

const TYPES = new Set(["index", "sourcetype", "host"]);

/** What security would lose without this data: the detections that read it, the ATT&CK
 * techniques they cover, and those nothing else on the stack covers. For an admin weighing a
 * cut to costly data. */
export function DetectionValuePanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const v = useMemo(() => (TYPES.has(entity.type) ? detectionValue(catalog, entity) : null), [catalog, entity]);
  if (!v || !v.detections.length) return null;
  const working = v.detections.filter((d) => d.state === "ready" || d.state === "conflict").length;
  const chip = (t: string) => <Link key={t} className="chip" to={`/coverage?technique=${encodeURIComponent(t)}`}>{t}</Link>;
  return (
    <section className="detection-value">
      <h2>Detection value</h2>
      <p className="small">
        {v.detections.length.toLocaleString()} detection{v.detections.length === 1 ? " reads" : "s read"} this data
        {" "}({working.toLocaleString()} can fire), covering {v.techniques.length.toLocaleString()} ATT&CK technique{v.techniques.length === 1 ? "" : "s"}.
      </p>
      {v.onlyHere.length > 0 && (
        <p className="small">
          <span className="status-label status-warning">! Only covered here</span>{" "}
          No other working detection on the stack covers {v.onlyHere.length === 1 ? "this technique" : "these techniques"}: cutting this data leaves {v.onlyHere.length === 1 ? "it" : "them"} undetected.{" "}
          <span className="chips">{v.onlyHere.map(chip)}</span>
        </p>
      )}
      {v.techniques.length > v.onlyHere.length && (
        <p className="small muted">Also covered by other detections: <span className="chips">{v.techniques.filter((t) => !v.onlyHere.includes(t)).map(chip)}</span></p>
      )}
      <DataTable
        rows={v.detections}
        rowKey={(d) => d.entity.id}
        csvName={`delvecat-detection-value-${entity.name.replace(/[^\w.-]+/g, "_")}.csv`}
        label="Detections reading this data"
        limit={20}
        columns={[
          { label: "Detection", value: (d) => d.entity.displayName ?? d.entity.name, render: (d) => <><Link to={entityPath(d.entity.id)}>{d.entity.displayName ?? d.entity.name}</Link><StackTag instance={d.entity.instance} /></> },
          { label: "State", value: (d) => STATE_LABELS[d.state], render: (d) => (
            <span className={`status-label ${d.state === "ready" ? "status-good" : "status-warning"}`}>{d.state === "ready" ? "✓" : "!"} {STATE_LABELS[d.state]}</span>
          ) },
          { label: "Techniques", value: (d) => d.techniques.join(", ") },
        ]}
      />
      <p className="muted small">Found through lineage: searches that read this {entity.type === "host" ? "host's sourcetypes and indexes" : entity.type}, also through the risk and notable indexes other detections write.</p>
    </section>
  );
}
