/**
 * Coverage out of the app: an ATT&CK Navigator layer (to open in MITRE's Navigator next to
 * threat-intel layers) and a CSV of every detection with its state and blockers.
 */
import type { AttackData, Coverage, DetectionStatus } from "./coverage";
import { STATE_LABELS } from "./coverage";

/** Can fire, or fired though a check says it cannot: Coverage's rule for "covered". */
const works = (d: DetectionStatus) => d.state === "ready" || d.state === "conflict";

/** The Navigator's colours for the matrix's two states, close to the app's own. */
export const LAYER_COLOURS = { covered: "#5cb85c", weak: "#f0ad4e" } as const;

export interface NavigatorLayer {
  name: string;
  versions: { attack?: string; navigator: string; layer: string };
  domain: "enterprise-attack";
  description: string;
  techniques: {
    techniqueID: string;
    score: number;
    color: string;
    comment: string;
    enabled: boolean;
    metadata: { name: string; value: string }[];
    showSubtechniques: boolean;
  }[];
  gradient: { colors: string[]; minValue: number; maxValue: number };
  legendItems: { label: string; color: string }[];
  showTacticRowBackground: boolean;
  selectTechniquesAcrossTactics: boolean;
  selectSubtechniquesWithParent: boolean;
}

/** A Navigator layer (format 4.5) of the techniques detections map to, as mapped (a
 * sub-technique stays a sub-technique). Score: how many detections that can fire map to it;
 * green when one can fire, amber when none can. */
export function navigatorLayer(cov: Coverage, attack: AttackData, name: string): NavigatorLayer {
  const known = new Set(attack.techniques.map((t) => t.id));
  const by = new Map<string, DetectionStatus[]>();
  for (const d of cov.detections) {
    for (const t of new Set(d.techniques)) {
      if (!known.has(t)) continue;
      const list = by.get(t) ?? [];
      list.push(d);
      by.set(t, list);
    }
  }
  const techniques = [...by].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([id, ds]) => {
    const firing = ds.filter(works);
    return {
      techniqueID: id,
      score: firing.length,
      color: firing.length ? LAYER_COLOURS.covered : LAYER_COLOURS.weak,
      comment: ds.map((d) => `${d.entity.displayName ?? d.entity.name} (${STATE_LABELS[d.state]})`).join("; "),
      enabled: true,
      metadata: ds.map((d) => ({ name: d.entity.displayName ?? d.entity.name, value: STATE_LABELS[d.state] })),
      // Sub-techniques with their own entries show under their parent in the Navigator.
      showSubtechniques: [...by.keys()].some((x) => x.startsWith(`${id}.`)),
    };
  });
  return {
    name,
    versions: { ...(attack.version ? { attack: attack.version.split(".")[0] } : {}), navigator: "5.1.0", layer: "4.5" },
    domain: "enterprise-attack",
    description: `Detection coverage from Delvecat: ${cov.detections.length} detections, ${cov.detections.filter(works).length} can fire.`,
    techniques,
    gradient: { colors: ["#ffffff", LAYER_COLOURS.covered], minValue: 0, maxValue: Math.max(1, ...techniques.map((t) => t.score)) },
    legendItems: [
      { label: "A detection that can fire", color: LAYER_COLOURS.covered },
      { label: "Detections, none can fire", color: LAYER_COLOURS.weak },
    ],
    showTacticRowBackground: false,
    selectTechniquesAcrossTactics: true,
    selectSubtechniquesWithParent: false,
  };
}

/** Every detection, one row each with its state, what stops it and what it maps to. */
export function detectionRows(detections: DetectionStatus[], stackName: (id: string) => string, tuned?: (d: DetectionStatus) => string): (string | number | undefined)[][] {
  const rows: (string | number | undefined)[][] = [[
    "Detection", "Stack", "App", "State", "Blockers", "Techniques", "Data models", "Last fired", "Times fired", "Risk events",
    // Whether its ESCU filter macro was changed from search * (tuning.ts), when asked for.
    ...(tuned ? ["Tuned"] : []),
  ]];
  for (const d of detections) {
    rows.push([
      d.entity.displayName ?? d.entity.name, stackName(d.entity.instance), d.entity.app ?? "", STATE_LABELS[d.state],
      d.blockers.map((b) => b.message).join("; "), d.techniques.join(" "), d.dataModels.join(" "),
      d.lastFired ?? "", d.fired ?? "", d.riskEvents ?? "",
      ...(tuned ? [tuned(d)] : []),
    ]);
  }
  return rows;
}
