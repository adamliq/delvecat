/** The bloom graph's pieces that need no state of the graph: node shapes and sizes, and the
 * side panel's facts and neighbour counts. */
import { groupRadius } from "./limits";
import { useMemo, type ReactNode } from "react";
import type { SimulationNodeDatum } from "d3-force";
import type { Entity } from "../../generated/catalog";
import type { Catalog } from "../../lib/catalog";
import type { GraphLink, GraphModel, StageDef } from "../../lib/graphModel";
import { pluralTypeLabel, typeLabel } from "../../lib/labels";
import { propLabel } from "../../lib/propertyFormat";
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

/** The node's mark: a shape for each stage, so stages read without colour too. */
export function Shape({ def, r, bundle, fill }: { def?: StageDef; r: number; bundle?: boolean; fill?: string }) {
  const cls = `bloom-shape${bundle ? " bloom-bundle" : ""}`;
  const style = { fill: fill ?? def?.color };
  const shape = def?.shape ?? "circle";
  if (shape === "square") return <rect className={cls} style={style} x={-r} y={-r} width={2 * r} height={2 * r} rx={3} />;
  if (shape === "diamond") return <rect className={cls} style={style} x={-r * 0.8} y={-r * 0.8} width={r * 1.6} height={r * 1.6} transform="rotate(45)" />;
  if (shape === "hexagon" || shape === "triangle") {
    const k = shape === "hexagon" ? 6 : 3;
    const pts = Array.from({ length: k }, (_, i) => { const a = (2 * Math.PI * i) / k - (k === 3 ? Math.PI / 2 : 0); return `${r * 1.1 * Math.cos(a)},${r * 1.1 * Math.sin(a)}`; }).join(" ");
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
  const series = observed?.dailyEvents as { start: string; counts: number[] } | undefined;
  const facts: [string, ReactNode][] = [
    ["Instance", catalog.bundle.instances.find((i) => i.id === entity.instance)?.name ?? entity.instance],
    ...(entity.app ? [["App", entity.app] as [string, ReactNode]] : []),
    ...(entity.owner ? [["Owner", entity.owner] as [string, ReactNode]] : []),
    ...(entity.disabled ? [["Enabled", "No"] as [string, ReactNode]] : []),
    ...(entity.health?.status && entity.health.status !== "ok"
      ? [["Health", <span key="h" className={`status-label status-${entity.health.status}`}>{entity.health.checks?.map((c) => c.message).join("; ") || entity.health.status}</span>] as [string, ReactNode]]
      : []),
    ...(entity.description ? [["Description", entity.description] as [string, ReactNode]] : []),
  ];
  const entries = Object.entries(props).filter(([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && !v.length));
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
export function Neighbours({ model, catalog, id, onExpand }: {
  model: GraphModel; catalog: Catalog; id: string;
  onExpand?: (kind: string, outgoing: boolean) => void;
}) {
  const by = useMemo(() => {
    const m = new Map<string, { kind: string; out: boolean; n: number; types: Map<string, number> }>();
    for (const n of model.neighbours(catalog, id)) {
      const out = n.link.source === id;
      const key = `${out ? ">" : "<"}${n.link.kind}`;
      let g = m.get(key);
      if (!g) m.set(key, (g = { kind: n.link.kind, out, n: 0, types: new Map() }));
      g.n++;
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
          {onExpand && (
            <button type="button" className="link-btn small" onClick={() => onExpand(g.kind, g.out)}
              aria-label={`Expand only ${g.out ? "outgoing" : "incoming"} ${g.kind} relationships`}>Expand</button>
          )}
        </li>
      ))}
    </ul>
  );
}
