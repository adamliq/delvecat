import { Link, useSearchParams } from "react-router-dom";
import { BuildPartsLibrary } from "../components/BuildPartsLibrary";
import { FilterBar } from "../components/FilterBar";
import "./BuildPartsPage.css";

/** Build parts: everything the Build page can collect, step by step (Help menu). */
export function BuildPartsPage() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const setQ = (v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set("q", v); else n.delete("q"); return n; }, { replace: true });
  return (
    <div className="stack">
      <div>
        <h1>Build parts</h1>
        <p className="lede">
          Every part a build collects from the Build page, and every REST endpoint it reads and search it runs. The checks a
          build then runs are in the <Link to="/test-library">Test library</Link>.
        </p>
      </div>
      <FilterBar
        label="Filter build parts"
        fields={[{ kind: "search", key: "q", label: "Contains", value: q, placeholder: "number, part, endpoint or search",
          onChange: setQ }]}
        onClearAll={() => setQ("")}
      />
      <BuildPartsLibrary q={q} onClear={() => setQ("")} />
    </div>
  );
}
