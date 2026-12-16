/** The bloom graph's pieces that need no state of the graph: node shapes and sizes, and the
 * side panel's facts and neighbour counts. */
import { groupRadius } from "./limits";
import { markOf, markStyle, type MarkShape } from "../../lib/marks";
import { useMemo, type ReactNode } from "react";
import type { SimulationNodeDatum } from "d3-force";
import type { Entity } from "../../generated/catalog";
import type { Catalog } from "../../lib/catalog";
import type { GraphLink, GraphModel, StageDef } from "../../lib/graphModel";
import { pluralTypeLabel, typeLabel } from "../../lib/labels";
import { propLabel, SHOWN_ELSEWHERE } from "../../lib/propertyFormat";
import { PropContext, PropValue } from "../PropValue";
import { Sparkline } from "../Sparkline";

export interface Node extends SimulationNodeDatum {
  id: string;
  entity?: Entity;
  /** A bundle of an object's many neighbours of one type. */
  bundle?: { type: string; members: Entity[]; links: GraphLink[]; anchor: string };
  stage: string;
  label: string;
  weight: number;
  expanded?: boolean;
  /** A cluster: objects of one type in one area drawn as one (bloom/clusters.ts). */
  cluster?: { key: string; type: string; members: Node[] };
  /** Who brought it in (to fold it away again). */
  by?: string;
}

/** An object's radius: its weight on a log scale up to ``ref`` (the same whatever else is
 * drawn), for the stage the model sizes ("*": every object). */
export function radius(n: Node, sized?: string, ref?: number): number {
  if (n.cluster) return groupRadius(n.cluster.members.length, "group");
  if (n.bundle) return groupRadius(n.bundle.members.length, "bundle");
  if ((sized === "*" || n.stage === sized) && ref && n.weight > 0) return 9 + 17 * Math.min(1, Math.log10(1 + n.weight) / Math.log10(1 + ref));
  return 9;
}

/** A fixed offset in [-0.5, 0.5) for an id: where a new object first appears near the one it
 * came from, the same on every visit (so the layout is too). */
export function jitter(id: string, axis: number): number {
  let h = 2166136261 ^ axis;
  for (let i = 0; i < id.length; i++) h = Math.imul(h ^ id.charCodeAt(i), 16777619);
  return ((h >>> 0) % 10007) / 10007 - 0.5;
}

/** The node's mark: a shape for each area, so areas read without colour too. With a type,
 * the type's own mark (lib/marks.ts: the same in every graph, its contrast checked);
 * otherwise the stage's shape and colour. */
export function Shape({ def, shape, r, bundle, fill, type }: { def?: StageDef; shape?: MarkShape; r: number; bundle?: boolean; fill?: string; type?: string }) {
  const cls = `bloom-shape${type ? " mark" : ""}${bundle ? " bloom-bundle" : ""}`;
  const style = (type ? markStyle(type) : { fill: fill ?? def?.color }) as React.CSSProperties;
  const s = shape ?? (type ? markOf(type).shape : def?.shape) ?? "circle";
  if (s === "square") return <rect className={cls} style={style} x={-r} y={-r} width={2 * r} height={2 * r} rx={3} />;
  if (s === "diamond") return <rect className={cls} style={style} x={-r * 0.8} y={-r * 0.8} width={r * 1.6} height={r * 1.6} transform="rotate(45)" />;
  if (s !== "circle") {
    const k = s === "hexagon" ? 6 : s === "pentagon" ? 5 : 3;
    const turn = s === "triangleDown" ? Math.PI / 2 : s === "hexagon" ? 0 : -Math.PI / 2;
    const pts = Array.from({ length: k }, (_, i) => { const a = (2 * Math.PI * i) / k + turn; return `${(r * 1.1 * Math.cos(a)).toFixed(2)},${(r * 1.1 * Math.sin(a)).toFixed(2)}`; }).join(" ");
    return <polygon className={cls} style={style} points={pts} />;
  }
  return <circle className={cls} style={style} r={r} />;
}

/** An object or a list of objects: shown under its name, the panel's whole width. */
const nested = (v: unknown) => typeof v === "object" && v !== null && (!Array.isArray(v) || v.some((x) => typeof x === "object" && x !== null));

/** The selected object's properties, formatted as on its own page (units, dates, links to
 * objects it names), with what was measured about it. Long lists stay folded. */
export function NodeProperties({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const props = { ...((entity.properties ?? {}) as Record<string, unknown>) };
  const observed = props.observed as Record<string, unknown> | undefined;
  delete props.observed;
  // Matching machines by name: said in the panel's note.
  delete props.splunkServerOf;
  delete props.ambiguousMachineName;
  delete props.machineGroupTooLarge;
  // The same retention twice ("Retention (days)" and the setting in seconds, shown in days): once.
  if (props.retentionDays != null) delete props.frozenTimePeriodInSecs;
  const series = observed?.dailyEvents as { start: string; counts: number[] } | undefined;
  const facts: [string, ReactNode][] = [
    ["Instance", catalog.bundle.instances.find((i) => i.id === entity.instance)?.name ?? entity.instance],
    ...(entity.app ? [["App", entity.app] as [string, ReactNode]] : []),
    ...(entity.owner ? [["Splunk owner", entity.owner] as [string, ReactNode]] : []),
    ...(entity.disabled ? [["Enabled", "No"] as [string, ReactNode]] : []),
    ...(entity.health?.status && entity.health.status !== "ok"
      ? [["Health", entity.health.checks?.length
          // One line each, the severity as a word: long messages wrap instead of being cut.
          ? <ul key="h" className="plain-list bloom-health">{entity.health.checks.map((c, i) => (
              <li key={i}><span className={`status-label status-${c.status}`}>{c.status === "critical" ? "Critical" : "Warning"}</span> {c.message}</li>
            ))}</ul>
          : <span key="h" className={`status-label status-${entity.health.status}`}>{entity.health.status}</span>] as [string, ReactNode]]
      : []),
    ...(entity.description ? [["Description", entity.description] as [string, ReactNode]] : []),
    // A data model's datasets in a number: the list is on its own page (Datasets tab).
    ...(entity.type === "dataModel" && Array.isArray(props.datasets) && props.datasets.length
      ? [["Datasets", props.datasets.length.toLocaleString()] as [string, ReactNode]] : []),
  ];
  // Shown once: a property that says what a fact above says (its description), or what an
  // earlier property says under the same name (rule_type and ruleType, both "aggregation").
  const same = (v: unknown) => (typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? String(v).trim().toLowerCase() : JSON.stringify(v));
  const seen = new Set(facts.filter(([, v]) => typeof v === "string").map(([k, v]) => `${k}|${same(v)}`));
  const elsewhere = SHOWN_ELSEWHERE[entity.type];
  const entries = Object.entries(props).filter(([k]) => !elsewhere?.has(k)).filter(([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && !v.length)).filter(([k, v]) => {
    const key = `${propLabel(k)}|${same(v)}`;
    if (seen.has(key)) return false;
    seen.add(key); return true;
  });
  const measured = Object.entries(observed ?? {}).filter(([k]) => k !== "dailyEvents");
  return (
    <PropContext.Provider value={{ catalog, entity }}>
      <dl className="bloom-facts">
        {facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
      </dl>
      {series && <Sparkline series={series} width={240} height={34} label={`Daily events for ${entity.name}`} />}
      {entries.length > 0 && (
        <details className="bloom-props" open={entries.length <= 12}>
          <summary className="small">Properties <span className="muted">({entries.length})</span></summary>
          <dl className="bloom-facts">
            {entries.map(([k, v]) => <div key={k} className={nested(v) ? "wide" : undefined}><dt title={k}>{propLabel(k)}</dt><dd><PropValue value={v} name={k} /></dd></div>)}
          </dl>
        </details>
      )}
      {measured.length > 0 && (
        <details className="bloom-props" open={measured.length <= 6}>
          <summary className="small">Observed <span className="muted">({measured.length})</span></summary>
          <dl className="bloom-facts">
            {measured.map(([k, v]) => <div key={k} className={nested(v) ? "wide" : undefined}><dt title={k}>{propLabel(k)}</dt><dd><PropValue value={v} name={k} /></dd></div>)}
          </dl>
        </details>
      )}
    </PropContext.Provider>
  );
}

/** Its neighbours by relationship and direction (as Bloom's expand menu): "→ reads 2
 * indexes", "← uses 3 saved searches", each to expand on its own. */
export function Neighbours({ model, catalog, id, onExpand, isShown }: {
  model: GraphModel; catalog: Catalog; id: string;
  onExpand?: (kind: string, outgoing: boolean) => void;
  /** Whether all of these objects are drawn already: then the relationship says so, not Expand. */
  isShown?: (ids: string[]) => boolean;
}) {
  const by = useMemo(() => {
    const m = new Map<string, { kind: string; out: boolean; n: number; types: Map<string, number>; ids: string[] }>();
    for (const n of model.neighbours(catalog, id)) {
      const out = n.link.source === id;
      const key = `${out ? ">" : "<"}${n.link.kind}`;
      let g = m.get(key);
      if (!g) m.set(key, (g = { kind: n.link.kind, out, n: 0, types: new Map(), ids: [] }));
      g.n++;
      g.ids.push(n.entity.id);
      g.types.set(n.entity.type, (g.types.get(n.entity.type) ?? 0) + 1);
    }
    return [...m.values()].sort((a, b) => b.n - a.n);
  }, [model, catalog, id]);
  if (!by.length) return <p className="small muted">Nothing connects to it here.</p>;
  return (
    <ul className="small bloom-neighbours" aria-label="Relationships">
      {by.map((g) => (
        <li key={`${g.out}${g.kind}`}>
          <span className="bloom-rel">{g.out ? `${g.kind} →` : `← ${g.kind}`}</span>{" "}
          {[...g.types.entries()].sort((a, b) => b[1] - a[1]).map(([t, n]) => `${n.toLocaleString()} ${n === 1 ? typeLabel(t as Entity["type"]) : pluralTypeLabel(t as Entity["type"])}`).join(", ")}
          {onExpand && isShown?.(g.ids) && <span className="muted"> · shown</span>}
          {onExpand && !isShown?.(g.ids) && (
            <button type="button" className="link-btn small" onClick={() => onExpand(g.kind, g.out)}
              aria-label={`Expand only ${g.out ? "outgoing" : "incoming"} ${g.kind} relationships`}>Expand</button>
          )}
        </li>
      ))}
    </ul>
  );
}
