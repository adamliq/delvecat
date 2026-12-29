import { useMemo } from "react";
import { FILTER } from "../lib/filterLabels";
import { NoMatches } from "../components/NoMatches";
import { Link } from "react-router-dom";
import { DataTable, type Column } from "../components/DataTable";
import { FilterBar } from "../components/FilterBar";
import { LazyDetails } from "../components/LazyDetails";
import { StatTile, StatTiles } from "../components/StatTile";
import type { EntityType } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { CHECK_LINKS, CHECK_RULES, thresholdLabel, thresholdValue } from "../lib/checkRules";
import { CHECK_TITLES, checkTitle } from "../lib/findings";
import { DEFAULT_THRESHOLDS, REMEDIES, SECTIONS, presentSections, sectionOf } from "../lib/healthView";
import { typeLabel } from "../lib/labels";
import { useHistoryParams } from "../lib/urlState";

interface Row {
  /** Place in the full list (by area, then title): the same whatever is filtered or sorted. */
  no: number;
  id: string;
  title: string;
  area: string;
  areaTitle: string;
  appliesTo: string;
  warning: string;
  critical: string;
  thresholds: [string, string][];
  needs: string;
  why: string;
  fix: string;
  investigate: boolean;
  nowCritical: number;
  nowWarning: number;
}

const areaTitle = (id: string) => SECTIONS.find((s) => s.id === id)?.title ?? "Other";

/** Every health check Delvecat runs: what it looks at, when it warns and when it is critical,
 * the thresholds it uses (as this build set them), and how many objects it flags now. */
export function ChecksPage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useHistoryParams();
  const set = (key: string, value: string) =>
    setParams((p) => {
      const next = new URLSearchParams(p);
      if (value) next.set(key, value);
      else next.delete(key);
      return next;
    });
  const clearAll = () => setParams((p) => { const n = new URLSearchParams(p); for (const k of ["q", "area", "severity", "found"]) n.delete(k); return n; });

  // Thresholds as this catalog's build set them (the first stack's report), else the defaults.
  const thresholds = useMemo(() => {
    const report = catalog.bundle.ingestionReport?.find((r) => r.connector === "health") as { thresholds?: Record<string, number> } | undefined;
    return { ...DEFAULT_THRESHOLDS, ...(report?.thresholds ?? {}) } as Record<string, number>;
  }, [catalog]);
  const measured = useMemo(() => catalog.bundle.ingestionReport?.some((r) => r.connector === "health") ?? false, [catalog]);

  // Objects each check flags in this catalog.
  const now = useMemo(() => {
    const out = new Map<string, { critical: number; warning: number }>();
    for (const e of catalog.entities) {
      for (const c of e.health?.checks ?? []) {
        if (c.status !== "warning" && c.status !== "critical") continue;
        const n = out.get(c.check) ?? { critical: 0, warning: 0 };
        n[c.status] += 1;
        out.set(c.check, n);
      }
    }
    return out;
  }, [catalog]);

  const rows: Row[] = useMemo(() => {
    const ids = [...new Set([...Object.keys(CHECK_TITLES), ...now.keys()])];
    return ids.map((id): Omit<Row, "no"> => {
      const rule = CHECK_RULES[id];
      const remedy = REMEDIES[id];
      const area = sectionOf(id);
      return {
        id,
        title: checkTitle(id),
        area,
        areaTitle: areaTitle(area),
        appliesTo: (rule?.appliesTo ?? []).map((t) => (t === "*" ? "Any object" : typeLabel(t as EntityType))).join(", "),
        warning: rule?.warning ?? "",
        critical: rule?.critical ?? "",
        thresholds: (rule?.thresholds ?? []).map((k): [string, string] => [thresholdLabel(k), thresholdValue(k, thresholds[k])]),
        needs: rule?.needs ?? "",
        why: remedy?.why ?? "",
        fix: remedy?.fix ?? "",
        investigate: !!remedy?.spl,
        nowCritical: now.get(id)?.critical ?? 0,
        nowWarning: now.get(id)?.warning ?? 0,
      };
    }).sort((a, b) => SECTIONS.findIndex((s) => s.id === a.area) - SECTIONS.findIndex((s) => s.id === b.area) || a.title.localeCompare(b.title))
      .map((r, i) => ({ ...r, no: i + 1 }));
  }, [now, thresholds]);
  const areaOptions = useMemo(() => presentSections(rows, (r) => r.area), [rows]);

  const f = { q: params.get("q") ?? "", area: params.get("area") ?? "", severity: params.get("severity") ?? "", found: params.get("found") ?? "" };
  const shown = useMemo(() => {
    const text = f.q.trim().toLowerCase().replace(/^#/, "");
    // A number alone ("12" or "#12") finds that check.
    if (/^\d+$/.test(text)) return rows.filter((r) => String(r.no) === text);
    return rows.filter((r) =>
      (!f.area || r.area === f.area) &&
      (!f.severity || (f.severity === "critical" ? !!r.critical : !r.critical)) &&
      (!f.found || (f.found === "yes" ? r.nowCritical + r.nowWarning > 0 : r.nowCritical + r.nowWarning === 0)) &&
      (!text || [r.id, r.title, r.areaTitle, r.appliesTo, r.warning, r.critical, r.needs, r.why, r.fix, ...r.thresholds.flat()].join("\n").toLowerCase().includes(text)));
  }, [rows, f.q, f.area, f.severity, f.found]);

  const counts = useMemo(() => ({
    canBeCritical: rows.filter((r) => r.critical).length,
    flagging: rows.filter((r) => r.nowCritical + r.nowWarning > 0).length,
  }), [rows]);

  const columns: Column<Row>[] = useMemo(() => [
    { label: "No.", value: (r) => r.no, className: "checks-no" },
    { label: "Check", value: (r) => r.title, render: (r) => (
      <><strong>{r.title}</strong><div className="muted small"><code>{r.id}</code></div>
        {CHECK_LINKS[r.id] && <div className="small"><Link to={CHECK_LINKS[r.id].to}>{CHECK_LINKS[r.id].label}</Link></div>}</>
    ) },
    { label: "Area", value: (r) => r.areaTitle },
    { label: "Applies to", value: (r) => r.appliesTo, render: (r) => r.appliesTo || <span className="muted">—</span> },
    { label: "Warning when", value: (r) => r.warning, render: (r) => r.warning || <span className="muted">Never only a warning</span> },
    { label: "Critical when", value: (r) => r.critical, render: (r) => r.critical || <span className="muted">Never critical</span> },
    { label: "Thresholds", value: (r) => r.thresholds.map(([k, v]) => `${k}: ${v}`).join("; "), render: (r) => r.thresholds.length
      ? <ul className="plain-list small">{r.thresholds.map(([k, v]) => <li key={k}>{k}: <strong>{v}</strong></li>)}</ul>
      : <span className="muted">—</span> },
    { label: "Needs", value: (r) => r.needs, render: (r) => <span className="small">{r.needs || "—"}</span> },
    { label: "Why and how to fix", value: (r) => [r.why, r.fix].filter(Boolean).join(" Fix: "), noSort: true, render: (r) => (r.why || r.fix ? (
      <LazyDetails summary={<span className="small">Why it matters, how to fix{r.investigate ? ", search" : ""}</span>}>
        {() => <div className="small"><p>{r.why}</p><p><strong>Fix:</strong> {r.fix}</p>{r.investigate && <p className="muted">Each finding's “How to fix” has a search to look into it for that object.</p>}</div>}
      </LazyDetails>
    ) : <span className="muted">—</span>) },
    { label: "In this catalog", value: (r) => r.nowCritical * 1e7 + r.nowWarning, csv: (r) => (r.nowCritical + r.nowWarning
      ? [r.nowCritical ? `${r.nowCritical} critical` : "", r.nowWarning ? `${r.nowWarning} warning${r.nowWarning === 1 ? "" : "s"}` : ""].filter(Boolean).join(", ")
      : measured ? "None" : "Not measured"), render: (r) => (r.nowCritical + r.nowWarning
      ? <Link to={`/findings?check=${encodeURIComponent(r.id)}`}>
          {r.nowCritical ? <span className="status-critical">{r.nowCritical.toLocaleString()} critical</span> : null}
          {r.nowCritical && r.nowWarning ? ", " : ""}
          {r.nowWarning ? `${r.nowWarning.toLocaleString()} warning${r.nowWarning === 1 ? "" : "s"}` : ""}
        </Link>
      : <span className="muted">{measured ? "None" : "Not measured"}</span>) },
  ], [measured]);

  return (
    <div className="stack">
      <div>
        <h1>Test library</h1>
        <p className="lede">
          Every check a build runs against Splunk, numbered (type a number in Contains to find that check). What a build
          collects, part by part, is under <Link to="/build-parts">Build parts</Link>. For each check: what it applies to, when it warns and when it is critical, the thresholds
          it uses, what data it needs, and how many objects it flags in this catalog. Findings from these checks are on the{" "}
          <Link to="/findings">Findings</Link> and <Link to="/health">Health</Link> pages.
        </p>
        {!measured && <p className="muted small">This catalog was built without usage and health data, so no check ran: the table shows what they would look at.</p>}
      </div>
      <StatTiles label="Checks at a glance">
        <StatTile value={rows.length.toLocaleString()} label="checks" note={`in ${new Set(rows.map((r) => r.area)).size} areas`} />
        <StatTile value={counts.canBeCritical.toLocaleString()} label="can be critical" active={f.severity === "critical"}
          onClick={() => set("severity", f.severity === "critical" ? "" : "critical")} title="Show only these (again to show all)" />
        <StatTile value={counts.flagging.toLocaleString()} label="flag something now" active={f.found === "yes"}
          onClick={() => set("found", f.found === "yes" ? "" : "yes")} title="Show only these (again to show all)" />
      </StatTiles>
      <FilterBar
        label="Filter checks"
        count={{ shown: shown.length, total: rows.length, noun: "check", nouns: "checks" }}
        onClearAll={clearAll}
        fields={[
          { kind: "search", key: "q", label: "Contains", value: f.q, placeholder: "number, check, object type, condition or fix", onChange: (v) => set("q", v) },
          { kind: "select", key: "area", label: FILTER.area.label, value: f.area, allLabel: FILTER.area.all,
            options: areaOptions, onChange: (v) => set("area", v) },
          { kind: "select", ordered: true, key: "severity", label: FILTER.severity.label, value: f.severity, allLabel: FILTER.severity.all,
            options: [["critical", "Can be critical"], ["warning", "Warnings only"]], onChange: (v) => set("severity", v) },
          { kind: "select", ordered: true, key: "found", label: "In this catalog", value: f.found, allLabel: "All checks",
            options: [["yes", "Flags something"], ["no", "Flags nothing"]], onChange: (v) => set("found", v) },
        ]}
      />
      <DataTable
        className="mini-table checks-table"
        rows={shown}
        columns={columns}
        rowKey={(r) => r.id}
        limit={200}
        csvName="delvecat-test-library.csv"
        sortParam="sort"
        count={false} // the filter bar above says how many
        empty={<NoMatches noun="check" onClear={clearAll} />}
      />
    </div>
  );
}
