/** The graph's view settings (filters, Group machines, layout, arrows) and what was explored
 * (the steps taken, pins, the selected object), kept in the page address (g… parameters) so a
 * copied link opens the same graph. */
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";

/** One step of exploring, replayed in order: expand an object (e), expand only some of its
 * relationships (k: kind, outgoing), open a group (c), fold (f), hide (h), a path (t; with
 * false, or a choice with cleared, once cleared: its objects stay, no longer marked). */
export type Step = ["e", string] | ["k", string, string, boolean] | ["c", string] | ["f", string] | ["h", string] | ["t", string, string] | ["t", string, string, false] | ["t", string, string, PathChoice];
/** A route other than the first, or a path through busy objects: kept so a link draws the same. */
export interface PathChoice { at?: number; busy?: boolean; cleared?: boolean }

/** A path step whose path was cleared afterwards (its objects stay, unmarked). */
export const pathCleared = (s: Step) => s[0] === "t" && (s[3] === false || (typeof s[3] === "object" && !!s[3]?.cleared));
export type Pins = Record<string, [number, number]>;

const parseJson = <T,>(v: string | null, fallback: T, ok: (x: unknown) => boolean): T => {
  if (!v) return fallback;
  try { const x = JSON.parse(v); return ok(x) ? (x as T) : fallback; } catch { return fallback; }
};
const isSteps = (x: unknown) => Array.isArray(x) && x.every((s) => Array.isArray(s) && typeof s[0] === "string" && typeof s[1] === "string");
const isPins = (x: unknown) => !!x && typeof x === "object" && !Array.isArray(x)
  && Object.values(x as object).every((p) => Array.isArray(p) && p.length === 2 && p.every((v) => typeof v === "number" && Number.isFinite(v)));

/** The query of the address now (the router lives in the hash), or undefined outside a browser. */
function liveParams(): URLSearchParams | undefined {
  if (typeof location === "undefined") return undefined;
  const q = location.hash.split("?")[1];
  return new URLSearchParams(q ?? "");
}

const G_KEYS = ["gstages", "gtypes", "glinks", "gstack", "gapp", "gissues", "gmin", "gmark", "ggroup", "glayout", "garrows", "gsteps", "gpins", "gsel"];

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
  // The g… values this page last put in the address. When the address then holds others, it was
  // changed from outside (a link or example opened while the graph is shown): read it again, or
  // the old filters would be put back over the new address and hide what it asks for.
  const written = useRef<string | undefined>(undefined);
  const gOf = (p: URLSearchParams) => G_KEYS.map((k) => p.get(k) ?? "").join("\u0000");
  useEffect(() => {
    const want: Record<string, string> = {
      gstages: [...hidden].join(","), gtypes: [...hiddenTypes].join(","), glinks: [...hiddenKinds].join(","),
      gstack: stack, gapp: app, gissues: problems ? "1" : "", gmin: minDaily ? String(minDaily) : "", gmark: mark, ggroup: grouped ? "1" : "",
      glayout: layout === "areas" ? "" : layout, garrows: arrows, gsteps: steps.length ? JSON.stringify(steps) : "",
      gpins: Object.keys(pins).length ? JSON.stringify(pins) : "", gsel: sel,
    };
    // Replaced, not pushed: this state is read from the address once, when the graph opens,
    // so a back within the page would show one view and say another.
    // Built on the address as it is now, not as this render saw it: a change the page made in
    // the same moment (Start here pushes a new start) must not be put back.
    const prev = liveParams() ?? params;
    // The address was changed from outside since this page last wrote it: the effect below reads it.
    if (written.current !== undefined && gOf(prev) !== written.current) return;
    if (Object.entries(want).every(([k, v]) => (prev.get(k) ?? "") === v)) { written.current = gOf(prev); return; }
    const next = new URLSearchParams(prev);
    for (const [k, v] of Object.entries(want)) if (v) next.set(k, v); else next.delete(k);
    written.current = gOf(next);
    setParams(next, { replace: true });
  // eslint-disable-next-line react-hooks/exhaustive-deps -- params only as a fallback; the address is read live
  }, [hidden, hiddenTypes, hiddenKinds, stack, app, problems, minDaily, mark, grouped, layout, arrows, steps, pins, sel, setParams]);
  // After the effect above, so a render that sees a new address does not first write the old view back.
  useEffect(() => {
    const now = gOf(params);
    if (written.current === undefined || now === written.current) return;
    written.current = now;
    const list = (k: string) => new Set((params.get(k) ?? "").split(",").filter(Boolean));
    setHidden(list("gstages")); setHiddenTypes(list("gtypes")); setHiddenKinds(list("glinks"));
    setStack(params.get("gstack") ?? ""); setApp(params.get("gapp") ?? ""); setProblems(params.get("gissues") === "1");
    setMinDaily(Number(params.get("gmin")) || 0); setMark(params.get("gmark") ?? ""); setGrouped(params.get("ggroup") === "1");
    const l = params.get("glayout"); setLayout(l === "force" || l === "flow" ? l : "areas");
    setArrows(params.get("garrows") ?? ""); setSteps(parseJson(params.get("gsteps"), [], isSteps));
    setPins(parseJson(params.get("gpins"), {}, isPins)); setSel(params.get("gsel") ?? "");
  // eslint-disable-next-line react-hooks/exhaustive-deps -- runs when the address changes
  }, [params]);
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
