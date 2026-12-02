/** The graph's view settings (filters, Group machines, layout, arrows) and what was explored
 * (the steps taken, pins, the selected object), kept in the page address (g… parameters) so a
 * copied link opens the same graph. */
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";

/** One step of exploring, replayed in order: expand an object (e), expand only some of its
 * relationships (k: kind, outgoing), open a group (c), fold (f), hide (h), a path (t). */
export type Step = ["e", string] | ["k", string, string, boolean] | ["c", string] | ["f", string] | ["h", string] | ["t", string, string];
export type Pins = Record<string, [number, number]>;

const parseJson = <T,>(v: string | null, fallback: T, ok: (x: unknown) => boolean): T => {
  if (!v) return fallback;
  try { const x = JSON.parse(v); return ok(x) ? (x as T) : fallback; } catch { return fallback; }
};
const isSteps = (x: unknown) => Array.isArray(x) && x.every((s) => Array.isArray(s) && typeof s[0] === "string" && typeof s[1] === "string");
const isPins = (x: unknown) => !!x && typeof x === "object" && !Array.isArray(x)
  && Object.values(x as object).every((p) => Array.isArray(p) && p.length === 2 && p.every((v) => typeof v === "number" && Number.isFinite(v)));

export function useGraphUrlState() {
  const [params, setParams] = useSearchParams();
  const listParam = (k: string) => new Set((params.get(k) ?? "").split(",").filter(Boolean));
  const [hidden, setHidden] = useState<Set<string>>(() => listParam("gstages"));
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(() => listParam("gtypes"));
  const [hiddenKinds, setHiddenKinds] = useState<Set<string>>(() => listParam("glinks"));
  const [stack, setStack] = useState(() => params.get("gstack") ?? "");
  const [app, setApp] = useState(() => params.get("gapp") ?? "");
  const [problems, setProblems] = useState(() => params.get("gissues") === "1");
  const [minDaily, setMinDaily] = useState(() => Number(params.get("gmin")) || 0);
  const [mark, setMark] = useState(() => params.get("gmark") ?? "");
  const [grouped, setGrouped] = useState(() => params.get("ggroup") === "1");
  const [layout, setLayout] = useState<"areas" | "force" | "flow">(() => { const v = params.get("glayout"); return v === "force" || v === "flow" ? v : "areas"; });
  /** "flow" or "stored" when chosen; "" for the graph's default. */
  const [arrows, setArrows] = useState(() => params.get("garrows") ?? "");
  const [steps, setSteps] = useState<Step[]>(() => parseJson(params.get("gsteps"), [], isSteps));
  const [pins, setPins] = useState<Pins>(() => parseJson(params.get("gpins"), {}, isPins));
  const [sel, setSel] = useState(() => params.get("gsel") ?? "");
  useEffect(() => {
    const want: Record<string, string> = {
      gstages: [...hidden].join(","), gtypes: [...hiddenTypes].join(","), glinks: [...hiddenKinds].join(","),
      gstack: stack, gapp: app, gissues: problems ? "1" : "", gmin: minDaily ? String(minDaily) : "", gmark: mark, ggroup: grouped ? "1" : "",
      glayout: layout === "areas" ? "" : layout, garrows: arrows, gsteps: steps.length ? JSON.stringify(steps) : "",
      gpins: Object.keys(pins).length ? JSON.stringify(pins) : "", gsel: sel,
    };
    // Replaced, not pushed: this state is read from the address once, when the graph opens,
    // so a back within the page would show one view and say another.
    setParams((prev) => {
      if (Object.entries(want).every(([k, v]) => (prev.get(k) ?? "") === v)) return prev;
      const next = new URLSearchParams(prev);
      for (const [k, v] of Object.entries(want)) if (v) next.set(k, v); else next.delete(k);
      return next;
    }, { replace: true });
  }, [hidden, hiddenTypes, hiddenKinds, stack, app, problems, minDaily, mark, grouped, layout, arrows, steps, pins, sel, setParams]);
  const filtersOn = hidden.size > 0 || hiddenTypes.size > 0 || hiddenKinds.size > 0 || !!stack || !!app || problems || minDaily > 0;
  const clearFilters = () => {
    setHidden(new Set()); setHiddenTypes(new Set()); setHiddenKinds(new Set());
    setStack(""); setApp(""); setProblems(false); setMinDaily(0); setMark("");
  };
  return {
    hidden, setHidden, hiddenTypes, setHiddenTypes, hiddenKinds, setHiddenKinds, stack, setStack, app, setApp,
    problems, setProblems, minDaily, setMinDaily, mark, setMark, grouped, setGrouped, filtersOn, clearFilters,
    layout, setLayout, arrows, setArrows, steps, setSteps, pins, setPins, sel, setSel,
  };
}
