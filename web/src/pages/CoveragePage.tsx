import { StackTag } from "../components/StackTag";
import { byLabel } from "../lib/alpha";
import { useEffect, useMemo, useRef, useState } from "react";
import { jumpTo } from "../lib/motion";
import { DataTable } from "../components/DataTable";
import { Link } from "react-router-dom";
import { useCatalog } from "../lib/CatalogContext";
import type { Entity } from "../generated/catalog";
import {
  coverage, dataModelCoverage, detectionsOf, loadAttack, STATE_LABELS,
  type AttackData, type CellState, type DetectionStatus, type TechniqueCell,
} from "../lib/coverage";
import { entityPath, searchPath } from "../lib/routes";
import { howToFix } from "../lib/coverageAdvice";
import { Meter } from "../components/Meter";
import { useUrlState } from "../lib/urlState";
import { oneOf } from "../lib/params";
import { StatTile, StatTiles } from "../components/StatTile";
import { detectionRows, navigatorLayer } from "../lib/attackExport";
import { downloadText, toCsv } from "../lib/health";
import { enableNext, techniquesGained } from "../lib/enableNext";
import { storyReadiness } from "../lib/storyReadiness";
import { filterMacroOf, tunedWord } from "../lib/tuning";
import { AutomationGapSection, EnableNextSection, StoryReadinessSection } from "../components/CoveragePlanning";
import "./CoveragePage.css";

/** One row per tactic: how many techniques have a working detection, a broken one, or none,
 * and which techniques are covered. Compact: the full matrix is one choice away. */
function TacticSummary({ columns, onShow, cellTo }: { columns: { tactic: { id: string; name: string }; cells: TechniqueCell[] }[]; onShow: (v: string) => void; cellTo: (id: string) => string }) {
  return (
    <>
      <DataTable
        rows={columns}
        rowKey={(c) => c.tactic.id}
        columns={[
          { label: "Tactic", value: (c) => c.tactic.name },
          { label: "Covered", value: (c) => c.cells.filter((x) => x.state === "covered").length },
          { label: "Cannot fire", value: (c) => c.cells.filter((x) => x.state === "weak").length },
          { label: "Techniques", value: (c) => c.cells.length },
          { label: "Coverage", value: (c) => c.cells.filter((x) => x.state === "covered").length / Math.max(1, c.cells.length), render: (c) => {
            const covered = c.cells.filter((x) => x.state === "covered").length;
            return <Meter value={covered} max={c.cells.length} label={`${Math.round((covered / Math.max(1, c.cells.length)) * 100)}%`} name={`Coverage of ${c.tactic.name}`} />;
          } },
          { label: "Techniques with detections", value: (c) => c.cells.filter((x) => x.state !== "none").map((x) => x.id).join(" "), render: (c) => (
            <span className="chips">{c.cells.filter((x) => x.state !== "none").map((x) => (
              <Link key={x.id} to={cellTo(x.id)} className={`chip attack-chip cell-${x.state}`} title={cellTitle(x)}>
                {CELL_ICON[x.state]} {x.id} {x.name}
              </Link>
            ))}</span>
          ) },
        ]}
      />
      <p className="small"><button type="button" className="link-btn" onClick={() => onShow("all")}>Show the full matrix</button> · <button type="button" className="link-btn" onClick={() => onShow("gaps")}>Show only gaps</button></p>
    </>
  );
}

const SHOW_VALUES = ["summary", "all", "gaps", "detected"] as const;

const CELL_ICON: Record<CellState, string> = { covered: "✓", weak: "!", none: "" };
const CELL_LABEL: Record<CellState, string> = {
  covered: "Covered by a detection that can fire",
  weak: "Detections exist but none can fire",
  none: "No detection",
};

function cellTitle(c: TechniqueCell): string {
  const lines = [`${c.id} ${c.name}`, CELL_LABEL[c.state]];
  for (const d of c.detections) lines.push(`• ${d.entity.displayName ?? d.entity.name} (${STATE_LABELS[d.state]})`);
  if (c.subtechniques) lines.push(c.state === "covered" && !c.direct
    ? `Partly: ${c.subsCovered.length} of ${c.subtechniques} sub-techniques (${c.subsCovered.join(", ")})`
    : `${c.subtechniques} sub-techniques rolled up`);
  if (c.stacks.length > 1 || (c.stacksCovered.length && c.stacksCovered.length < c.stacks.length)) lines.push(`Can fire on: ${c.stacksCovered.join(", ") || "no stack"} (of ${c.stacks.join(", ")})`);
  return lines.join("\n");
}

function DetectionLink({ d }: { d: DetectionStatus }) {
  return <Link to={`${entityPath(d.entity.id)}?tab=lineage`}>{d.entity.displayName ?? d.entity.name}</Link>;
}

export function CoveragePage() {
  const { catalog } = useCatalog();
  const [attack, setAttack] = useState<AttackData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [params, setParam] = useUrlState();
  const highlight = params.get("technique")?.toUpperCase().split(".")[0];
  // A technique asked for (a detection's chip links here) is shown in the matrix: the summary has no cells.
  const show = oneOf(params.get("show"), SHOW_VALUES, highlight ? "all" : "summary");
  const matrix = useRef<HTMLDivElement>(null);
  const hasDetections = useMemo(() => detectionsOf(catalog).length > 0, [catalog]);

  useEffect(() => {
    if (!hasDetections) return;
    let alive = true;
    loadAttack().then(
      (a) => { if (alive) { setAttack(a); setError(null); } },
      (e: Error) => { if (alive) setError(e.message); },
    );
    return () => { alive = false; };
  }, [hasDetections]);

  // One stack at a time, when there are several: a working staging copy does not cover
  // production.
  const stacks = useMemo(() => [...new Set(detectionsOf(catalog).map((e) => e.instance))].sort(), [catalog]);
  const stack = stacks.length > 1 && stacks.includes(params.get("stack") ?? "") ? params.get("stack")! : undefined;
  const cov = useMemo(() => (attack ? coverage(catalog, attack, stack) : null), [catalog, attack, stack]);
  const models = useMemo(() => (cov ? dataModelCoverage(catalog, cov.detections) : []), [catalog, cov]);
  // Disabled detections only their switch stops, and readiness by analytic story.
  const candidates = useMemo(() => (cov ? enableNext(catalog, cov) : []), [catalog, cov]);
  const gained = useMemo(() => techniquesGained(candidates), [candidates]);
  const stories = useMemo(() => (cov ? storyReadiness(catalog, cov.detections, stack) : []), [catalog, cov, stack]);
  // ?gain=1: the matrix shows, in blue, what enabling those detections would cover.
  const preview = params.get("gain") === "1";
  // The RBA and drilldown tiles link to Search, which looks at every saved search (a risk rule
  // need not carry ATT&CK annotations to be one): counted the same way, on the stack chosen.
  const rba = useMemo(() => {
    const roleOf = (e: Entity) => (e.properties as { rbaRole?: string } | undefined)?.rbaRole;
    const riskOnly: Entity[] = [], incidentRules: Entity[] = [], noDrilldown: Entity[] = [];
    for (const e of catalog.entities) {
      if (stack && e.instance !== stack) continue;
      const role = roleOf(e);
      if (role === "riskOnly") riskOnly.push(e);
      else if (role === "incidentRule") incidentRules.push(e);
      const p = e.properties as { createsNotable?: boolean; drilldowns?: { disabled?: boolean }[] } | undefined;
      if (!e.disabled && p?.createsNotable && !p.drilldowns?.some((x) => !x.disabled)) noDrilldown.push(e);
    }
    return { riskOnly, incidentRules, noDrilldown };
  }, [catalog, stack]);
  // ...and scrolled to once the matrix is there (its first tactic: a technique can be in several).
  useEffect(() => {
    if (highlight) matrix.current?.querySelector(".cell-highlight")?.scrollIntoView?.({ block: "center", inline: "center" });
  }, [highlight, cov]);
  // ?at=blocked (from Microsoft cloud logs): open on the detections that cannot fire.
  const at = params.get("at");
  useEffect(() => {
    // ?at=blocked (Microsoft cloud logs), ?at=enable, ?at=stories (a story's page), ?at=automation.
    const target = { blocked: "cov-blocked", enable: "cov-enable-next", stories: "cov-stories", automation: "cov-automation" }[at ?? ""];
    if (target && cov) jumpTo(document.getElementById(target));
  }, [at, cov]);

  // A technique opened in the side panel (?cell=); a technique asked for opens it too.
  const openId = params.get("cell")?.toUpperCase().split(".")[0] || highlight;
  const cellTo = (id: string) => { const next = new URLSearchParams(params); next.set("cell", id); return `?${next}`; };
  const closeCell = () => setParam({ cell: null, technique: null, show: params.get("show") ?? (highlight ? "all" : null) });
  useEffect(() => {
    if (!openId) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") closeRef.current(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [openId]);
  const closeRef = useRef(closeCell);
  closeRef.current = closeCell;

  if (!hasDetections) {
    return (
      <div className="stack">
        <h1>Detection coverage</h1>
        <p className="muted">This bundle has no detections (Enterprise Security correlation searches or searches with ATT&CK annotations).</p>
      </div>
    );
  }
  if (error) return <div className="stack"><h1>Detection coverage</h1><p className="error">{error}</p></div>;
  if (!cov || !attack) return <div className="stack"><h1>Detection coverage</h1><p className="muted" role="status">Loading ATT&CK reference data…</p></div>;

  const ready = cov.detections.filter((d) => d.state === "ready");
  const blocked = cov.detections.filter((d) => d.state !== "ready");
  const disabled = blocked.filter((d) => d.state === "disabled");
  const muted = blocked.filter((d) => d.state === "muted");
  const conflict = blocked.filter((d) => d.state === "conflict");
  const broken = blocked.length - disabled.length - muted.length - conflict.length;
  const fixes = new Map(blocked.map((d) => [d, howToFix(catalog, d)]));
  const { riskOnly, incidentRules, noDrilldown } = rba;
  const emptyTactics = cov.columns.filter((c) => !c.cells.some((x) => x.state === "covered"));
  const setShow = (v: string) => setParam({ show: v === "summary" && !highlight ? null : v });
  const visible = (c: TechniqueCell) =>
    show === "all" || show === "summary" || (show === "gaps" ? c.state !== "covered" : c.state !== "none") || c.id === highlight;

  // Filtered views drop tactics with nothing to show, so the matrix stays readable.
  const shownColumns = show === "all" ? cov.columns : cov.columns.filter((c) => c.cells.some(visible));
  const stackName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const fileStack = stack ? `-${stack.replace(/[^\w.-]+/g, "_")}` : "";
  const downloadLayer = () => {
    const layer = navigatorLayer(cov, attack, `Delvecat coverage${stack ? ` (${stackName(stack)})` : ""}`);
    downloadText(`delvecat-attack-layer${fileStack}.json`, JSON.stringify(layer, null, 2), "application/json");
  };
  const downloadDetections = () => downloadText(`delvecat-detections${fileStack}.csv`, toCsv(detectionRows(cov.detections, stackName, (d) => tunedWord(filterMacroOf(catalog, d.entity)))));
  const openCell = openId ? cov.columns.flatMap((c) => c.cells).find((c) => c.id === openId) : undefined;
  const openTactics = openCell ? cov.columns.filter((c) => c.cells.includes(openCell)).map((c) => c.tactic.name) : [];

  return (
    <div className="stack">
      <div>
        <h1>Detection coverage</h1>
        <p className="lede">
          Which MITRE ATT&CK techniques and CIM data models your detections cover, and which detections cannot fire.
        </p>
      </div>

      <StatTiles label="Coverage at a glance">
        <StatTile value={cov.detections.length.toLocaleString()} label="detections" />
        <StatTile value={ready.length.toLocaleString()} label="can fire" />
        <StatTile value={broken.toLocaleString()} label="enabled but cannot fire" title="Broken references, no data, or Health findings that stop them" severity={broken ? "critical" : undefined} />
        <StatTile value={disabled.length.toLocaleString()} label="disabled" />
        {candidates.length > 0 && <StatTile value={candidates.length.toLocaleString()} label="ready once enabled" title="Disabled detections that nothing else stops: Enable next" onClick={() => (at === "enable" ? jumpTo(document.getElementById("cov-enable-next")) : setParam({ at: "enable" }))} />}
        {muted.length > 0 && <StatTile value={muted.length.toLocaleString()} label="muted by a suppression" title="Enabled, but a suppression in force hides all of their findings" severity="warning" />}
        {conflict.length > 0 && <StatTile value={conflict.length.toLocaleString()} label="fired, though checks say they cannot" title="Their usage shows they fired or made risk events: the checks may be stale or wrong" severity="warning" />}
        <StatTile value={riskOnly.length.toLocaleString()} label="risk rules (risk only)" title="Detections that only create risk events: they make findings through an incident rule" to={searchPath({ rbaRole: "Risk rule (risk only)", instance: stack })} />
        <StatTile value={incidentRules.length.toLocaleString()} label="finding-based detections" title="Detections that read risk events or findings and turn them into findings (incident rules)" to={searchPath({ rbaRole: "Finding-based detection (incident rule)", instance: stack })} />
        <StatTile value={noDrilldown.length.toLocaleString()} label="findings with no drilldown" title="Enabled detections that make findings but give the analyst no drilldown search" to={searchPath({ drilldown: "no drilldown", instance: stack })} />
        <StatTile value={cov.topLevelCovered.toLocaleString()} of={cov.topLevelTotal.toLocaleString()} label="techniques covered" />
        <StatTile value={emptyTactics.length.toLocaleString()} of={cov.columns.length.toLocaleString()} label="tactics with no working detection" severity={emptyTactics.length ? "warning" : undefined} />
      </StatTiles>

      {blocked.length > 0 && (
        <section id="cov-blocked">
          <h2>Detections that cannot fire</h2>
          <DataTable
            rows={blocked}
            rowKey={(d) => d.entity.id}
            csvName="delvecat-detections-that-cannot-fire.csv"
            columns={[
              { label: "Detection", value: (d) => d.entity.displayName ?? d.entity.name, render: (d) => <><DetectionLink d={d} /><StackTag instance={d.entity.instance} /></> },
              { label: "Why", value: (d) => [STATE_LABELS[d.state], ...d.blockers.map((b) => b.message)].join("; "), render: (d) => (
                <><span className="status-label status-warning">! {STATE_LABELS[d.state]}</span>
                  {d.blockers.length > (d.state === "conflict" ? 0 : 1) || d.state === "conflict"
                    ? <ul className="plain-list muted small">{d.blockers.map((b, i) => <li key={i}>{b.message}</li>)}</ul>
                    : d.entity.lineage?.unresolved?.length ? <div className="muted small">{d.entity.lineage.unresolved.join(", ")}</div> : null}</>
              ) },
              { label: "Last fired", value: (d) => d.lastFired ?? "", render: (d) => (
                <span className="small">{d.lastFired ? new Date(d.lastFired).toLocaleString() : <span className="muted">not in the window</span>}
                  {d.fired ? <div className="muted">{d.fired.toLocaleString()} times</div> : null}
                  {d.riskEvents ? <div className="muted">{d.riskEvents.toLocaleString()} risk events</div> : null}</span>
              ) },
              { label: "Techniques", value: (d) => d.techniques.join(", ") },
              { label: "Data models", value: (d) => d.dataModels.join(", ") },
              { label: "What would fix it", value: (d) => fixes.get(d)!.join(" "), render: (d) => (
                <ul className="plain-list small">{fixes.get(d)!.map((t) => <li key={t}>{t}</li>)}</ul>
              ) },
            ]}
          />
        </section>
      )}

      <EnableNextSection candidates={candidates} cov={cov} attack={attack} layerName={`Delvecat coverage${stack ? ` (${stackName(stack)})` : ""}`} fileStack={fileStack} cellTo={cellTo} />

      <section>
        <div className="results-bar">
          <h2>MITRE ATT&CK Enterprise {attack.version ? `v${attack.version}` : ""}</h2>
          {stacks.length > 1 && (
            <label className="sort">
              Stack
              <select value={stack ?? ""} onChange={(e) => setParam({ stack: e.target.value || null })}>
                <option value="">All stacks</option>
                {byLabel(stacks, (id) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id).map((id) => <option key={id} value={id}>{catalog.bundle.instances.find((i) => i.id === id)?.name ?? id}</option>)}
              </select>
            </label>
          )}
          {gained.size > 0 && (
            <label className="sort" title="Techniques that enabling the Enable next detections would cover, in blue">
              <input type="checkbox" checked={preview} onChange={(e) => setParam({ gain: e.target.checked ? "1" : null, show: e.target.checked && show === "summary" ? "all" : params.get("show") })} />
              Show what enabling the ready ones would cover
            </label>
          )}
          <label className="sort">
            Show
            <select value={show} onChange={(e) => setShow(e.target.value)}>
              <option value="summary">Summary by tactic</option>
              <option value="all">All techniques</option>
              <option value="detected">Techniques with detections</option>
              <option value="gaps">Gaps (not covered)</option>
            </select>
          </label>
        </div>
        <ul className="legend" aria-label="Legend">
          {(["covered", "weak", "none"] as CellState[]).map((s) => (
            <li key={s}><span className={`cell-swatch cell-${s}`} aria-hidden>{CELL_ICON[s]}</span>{CELL_LABEL[s]}</li>
          ))}
          {preview && <li><span className="cell-swatch cell-gain" aria-hidden>+</span>Covered once the ready ones are enabled ({gained.size})</li>}
        </ul>
        <p className="small coverage-exports">
          <button type="button" className="btn btn-small" onClick={downloadLayer} title="Open it in MITRE's ATT&CK Navigator (Open Existing Layer, Upload from local)">Download Navigator layer</button>{" "}
          <button type="button" className="btn btn-small" onClick={downloadDetections}>Download all detections (CSV)</button>
        </p>
        {show === "summary" && <TacticSummary columns={cov.columns} onShow={setShow} cellTo={cellTo} />}
        {show !== "summary" && shownColumns.length === 0 && <p className="muted">Nothing to show for this filter.</p>}
        {show !== "summary" && shownColumns.length > 0 && <div className="attack-scroll" ref={matrix}>
          <div className="attack-matrix" style={{ gridTemplateColumns: `repeat(${shownColumns.length}, minmax(132px, 1fr))` }}>
            {shownColumns.map(({ tactic, cells }) => {
              const covered = cells.filter((c) => c.state === "covered").length;
              return (
                <div key={tactic.id} className="attack-col">
                  <div className="attack-tactic" title={tactic.id}>
                    <span>{tactic.name}</span>
                    <span className="muted small">{covered} / {cells.length}</span>
                  </div>
                  {cells.filter(visible).map((c) => (
                    <Link key={c.id} to={cellTo(c.id)} aria-current={c.id === openId ? "true" : undefined}
                      className={`attack-cell cell-${c.state}${preview && gained.has(c.id) ? " cell-gain" : ""}${c.id === highlight || c.id === openId ? " cell-highlight" : ""}`} title={cellTitle(c) + (preview && gained.has(c.id) ? "\nCovered once the Enable next detections are switched on" : "")}>
                      <span className="attack-cell-name">{c.name}</span>
                      <span className="attack-cell-meta">
                        <span className="muted">{c.id}</span>
                        {preview && gained.has(c.id) && <span className="attack-gain"><span aria-hidden>+</span><span className="visually-hidden">Covered once the ready ones are enabled</span></span>}
                        {c.detections.length > 0 && <span className="attack-count">{CELL_ICON[c.state]} {c.detections.length}</span>}
                        {c.state === "covered" && !c.direct && c.subtechniques > 0 && <span className="muted" title="Sub-techniques with a detection that can fire">{c.subsCovered.length}/{c.subtechniques} sub</span>}
                      </span>
                    </Link>
                  ))}
                </div>
              );
            })}
          </div>
        </div>}
        {cov.unknownTechniques.length > 0 && (
          <p className="muted small">Not in this ATT&CK version (renamed or retired): {cov.unknownTechniques.join(", ")}</p>
        )}
      </section>

      {stories.length > 0 && <StoryReadinessSection rows={stories} fileStack={fileStack} />}

      {models.length > 0 && (
        <section>
          <h2>CIM data models used by detections</h2>
          <DataTable
            rows={models}
            rowKey={(m) => m.name}
            csvName="delvecat-cim-data-models.csv"
            columns={[
              { label: "Data model", value: (m) => m.name, render: (m) => (m.entity ? <Link to={`${entityPath(m.entity.id)}?tab=lineage`}>{m.name}</Link> : m.name) },
              { label: "In catalog", value: (m) => !!m.entity, render: (m) => (m.entity ? "Yes" : <span className="status-label status-warning">! Missing</span>) },
              { label: "Data flowing in", value: (m) => !!m.hasData, render: (m) => (m.hasData ? <span className="status-label status-good">✓ Yes</span> : <span className="status-label status-warning">! No</span>) },
              { label: "Accelerated", value: (m) => !!m.accelerated, render: (m) => (m.accelerated ? "Yes" : "No") },
              { label: "Detections", value: (m) => m.detections.length, render: (m) => m.detections.map((d, i) => <span key={d.entity.id}>{i > 0 && ", "}<DetectionLink d={d} /></span>) },
            ]}
          />
        </section>
      )}

      <AutomationGapSection catalog={catalog} stack={stack} fileStack={fileStack} />

      <p className="muted small">{attack.attribution}</p>
      {openCell && <TechniquePanel cell={openCell} tactics={openTactics} fixes={(d) => howToFix(catalog, d)} stackName={stackName} onClose={closeCell} />}
    </div>
  );
}

/** A technique's detections, with what stops each, beside the matrix; the MITRE page is a
 * link inside it. */
export function TechniquePanel({ cell, tactics, fixes, stackName, onClose }: { cell: TechniqueCell; tactics: string[]; fixes: (d: DetectionStatus) => string[]; stackName: (id: string) => string; onClose: () => void }) {
  const head = useRef<HTMLHeadingElement>(null);
  useEffect(() => { head.current?.focus(); }, [cell.id]);
  return (
    <aside className="server-panel technique-panel" aria-labelledby="technique-panel-title">
      <div className="server-panel-head">
        <h2 id="technique-panel-title" ref={head} tabIndex={-1}>{cell.id} {cell.name}</h2>
        <button type="button" className="btn btn-small" onClick={onClose} aria-label="Close the technique panel">Close</button>
      </div>
      <p className="small">
        <span className={`status-label ${cell.state === "covered" ? "status-good" : cell.state === "weak" ? "status-warning" : ""}`}>{CELL_ICON[cell.state]} {CELL_LABEL[cell.state]}</span>
      </p>
      <p className="small muted">
        {tactics.join(", ")}
        {cell.subtechniques > 0 && <> · {cell.subsCovered.length} of {cell.subtechniques} sub-techniques covered{cell.subsCovered.length ? ` (${cell.subsCovered.join(", ")})` : ""}</>}
        {cell.stacks.length > 1 && <> · can fire on {cell.stacksCovered.map(stackName).join(", ") || "no stack"} of {cell.stacks.map(stackName).join(", ")}</>}
      </p>
      <p className="small"><a href={`https://attack.mitre.org/techniques/${cell.id}/`} target="_blank" rel="noreferrer">{cell.id} on attack.mitre.org</a></p>
      <h3>Mapped detections</h3>
      {!cell.detections.length ? <p className="muted small">No detection maps to this technique or its sub-techniques.</p> : (
        <ul className="plain-list">
          {cell.detections.map((d) => (
            <li key={d.entity.id}>
              <DetectionLink d={d} /><StackTag instance={d.entity.instance} />{" "}
              <span className={`status-label ${d.state === "ready" ? "status-good" : "status-warning"}`}>{d.state === "ready" ? "✓" : "!"} {STATE_LABELS[d.state]}</span>
              <div className="muted small">Maps to {d.techniques.filter((t) => t.split(".")[0] === cell.id).join(", ")}</div>
              {d.blockers.length > 0 && <ul className="plain-list small">{d.blockers.map((b, i) => <li key={i}>{b.message}</li>)}</ul>}
              {d.state !== "ready" && fixes(d).length > 0 && <div className="small">What would fix it: {fixes(d).join(" ")}</div>}
            </li>
          ))}
        </ul>
      )}
    </aside>
  );
}
