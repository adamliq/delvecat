import type { Entity } from "../generated/catalog";

/** Objects a ``triggers`` relationship hands off to: they run on their own, so the
 * object that triggers them does not depend on them (risk, Used by and impact). */
export const HANDED_OFF: ReadonlySet<string> = new Set(["soarLabel", "soarPlaybook"]);

/** Alert actions that write the detection's own results: risk through them goes on to
 * what the detection writes. Other actions (email, Send to SOAR...) only fail themselves. */
export const RESULT_ACTIONS: ReadonlySet<string> = new Set(["notable", "risk"]);

/** How a ``triggers`` relationship to this object counts: "none" (a hand-off), "only"
 * (the triggering object depends on it, and no further) or "through" (a results action). */
export function triggerDependency(target: Entity | undefined): "none" | "only" | "through" {
  if (!target) return "only";
  if (HANDED_OFF.has(target.type)) return "none";
  return target.type === "adaptiveResponseAction" && RESULT_ACTIONS.has(target.name) ? "through" : "only";
}

