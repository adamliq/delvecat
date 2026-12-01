/** The graph's view settings (filters, Group machines), kept in the page address (g…
 * parameters) so a link opens the same view. */
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";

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
  useEffect(() => {
    const want: Record<string, string> = {
      gstages: [...hidden].join(","), gtypes: [...hiddenTypes].join(","), glinks: [...hiddenKinds].join(","),
      gstack: stack, gapp: app, gissues: problems ? "1" : "", gmin: minDaily ? String(minDaily) : "", gmark: mark, ggroup: grouped ? "1" : "",
    };
    // Replaced, not pushed: this state is read from the address once, when the graph opens,
    // so a back within the page would show one view and say another.
    setParams((prev) => {
      if (Object.entries(want).every(([k, v]) => (prev.get(k) ?? "") === v)) return prev;
      const next = new URLSearchParams(prev);
      for (const [k, v] of Object.entries(want)) if (v) next.set(k, v); else next.delete(k);
      return next;
    }, { replace: true });
  }, [hidden, hiddenTypes, hiddenKinds, stack, app, problems, minDaily, mark, grouped, setParams]);
  const filtersOn = hidden.size > 0 || hiddenTypes.size > 0 || hiddenKinds.size > 0 || !!stack || !!app || problems || minDaily > 0;
  const clearFilters = () => {
    setHidden(new Set()); setHiddenTypes(new Set()); setHiddenKinds(new Set());
    setStack(""); setApp(""); setProblems(false); setMinDaily(0); setMark("");
  };
  return {
    hidden, setHidden, hiddenTypes, setHiddenTypes, hiddenKinds, setHiddenKinds, stack, setStack, app, setApp,
    problems, setProblems, minDaily, setMinDaily, mark, setMark, grouped, setGrouped, filtersOn, clearFilters,
  };
}
