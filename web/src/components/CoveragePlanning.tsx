import { Link } from "react-router-dom";
import type { Catalog } from "../lib/catalog";
import { STATE_LABELS, type AttackData, type Coverage, type DetectionStatus } from "../lib/coverage";
import { navigatorLayer } from "../lib/attackExport";
import { automationGapSteps, type GapRow } from "../lib/automationGap";
import { enableReadyLayer, type EnableCandidate } from "../lib/enableNext";
import { downloadText } from "../lib/health";
import { entityPath } from "../lib/routes";
import { useSliced } from "../lib/sliced";
import type { StoryRow } from "../lib/storyReadiness";
import { DataTable } from "./DataTable";
import { Meter } from "./Meter";
import { StackTag } from "./StackTag";

function DetectionLink({ d }: { d: DetectionStatus }) {
  return <><Link to={entityPath(d.entity.id)}>{d.entity.displayName ?? d.entity.name}</Link><StackTag instance={d.entity.instance} /></>;
}

/** Long ESCU prose, cut for the table (the CSV has it whole). */
const cut = (s: string | undefined, n = 160) => (!s ? "" : s.length > n ? `${s.slice(0, n).trimEnd()}…` : s);

/** Disabled detections whose only blocker is that they are disabled, ranked by the coverage
 * they would add. */
export function EnableNextSection({ candidates, cov, attack, layerName, fileStack, cellTo }: {
  candidates: EnableCandidate[]; cov: Coverage; attack: AttackData; layerName: string; fileStack: string; cellTo: (id: string) => string;
}) {
  const downloadLayer = () => {
    const layer = enableReadyLayer(navigatorLayer(cov, attack, layerName), candidates, attack);
    downloadText(`delvecat-attack-layer-enable-ready${fileStack}.json`, JSON.stringify(layer, null, 2), "application/json");
  };
  return (
    <section id="cov-enable-next" aria-labelledby="cov-enable-next-title">
      <h2 id="cov-enable-next-title">Enable next</h2>
      <p className="muted small">
        Disabled detections that nothing else stops: the data they read is there, what they refer to resolves, the data models
        they read summaries of are accelerated (or have a summary), and their owner has a role that may search the indexes they
        read. First those that would cover ATT&CK techniques no working detection covers, then tactics with none, then analytic
        stories they would complete.
      </p>
      {!candidates.length ? <p className="muted small">None: every disabled detection has something else to fix first (see Detections that cannot fire).</p> : (
        <>
          <p className="small"><button type="button" className="btn btn-small" onClick={downloadLayer} title="The coverage layer with the techniques these would cover in blue">Download Navigator layer with these</button></p>
          <DataTable
            rows={candidates}
            rowKey={(c) => c.d.entity.id}
            csvName={`delvecat-enable-next${fileStack}.csv`}
            label="Detections to enable next"
            columns={[
              { label: "Detection", value: (c) => c.d.entity.displayName ?? c.d.entity.name, render: (c) => <DetectionLink d={c.d} /> },
              { label: "New techniques", value: (c) => c.newTechniques.length, csv: (c) => c.newTechniques.join(" "), render: (c) => (
                c.newTechniques.length ? <span className="chips">{c.newTechniques.map((t) => <Link key={t} className="chip attack-chip cell-gain" to={cellTo(t)}>{t}</Link>)}</span> : <span className="muted small">none new</span>
              ) },
              { label: "New tactics", value: (c) => c.newTactics.join("; ") },
              { label: "Analytic stories", value: (c) => c.stories.map((s) => s.name).join("; "), render: (c) => (
                <ul className="plain-list small">{c.stories.map((s) => <li key={s.name}>{s.name} <span className="muted">({s.working} of {s.total} can fire{c.completes.includes(s.name) ? "; this completes it" : ""})</span></li>)}</ul>
              ) },
              { label: "Fed by", value: (c) => [...c.feeds.dataModels, ...c.feeds.sourcetypes].join(", "), render: (c) => (
                <span className="small">{c.feeds.dataModels.length > 0 && <div>Data models: {c.feeds.dataModels.join(", ")}</div>}
                  {c.feeds.sourcetypes.length > 0 && <div>Sourcetypes: {c.feeds.sourcetypes.join(", ")}</div>}
                  {!c.feeds.sourcetypes.length && c.feeds.indexes.length > 0 && <div>Indexes: {c.feeds.indexes.join(", ")}</div>}</span>
              ) },
              { label: "Events a day", value: (c) => c.feeds.eventsPerDay },
              { label: "How to implement", value: (c) => c.howToImplement ?? "", render: (c) => <span className="small" title={c.howToImplement}>{cut(c.howToImplement) || <span className="muted">not given</span>}</span> },
              { label: "Known false positives", value: (c) => c.knownFalsePositives ?? "", render: (c) => <span className="small" title={c.knownFalsePositives}>{cut(c.knownFalsePositives) || <span className="muted">not given</span>}</span> },
            ]}
          />
        </>
      )}
    </section>
  );
}

/** One row per analytic story: how many of its detections can fire, would once enabled, or
 * are blocked. */
export function StoryReadinessSection({ rows, fileStack }: { rows: StoryRow[]; fileStack: string }) {
  return (
    <section id="cov-stories" aria-labelledby="cov-stories-title">
      <h2 id="cov-stories-title">By analytic story</h2>
      <p className="muted small">Each ES analytic story: how many of its detections can fire, would once switched on, or have something else to fix (stories no catalogued detection names are listed last). Sort by Readiness or by Gap (detections that cannot fire yet).</p>
      <DataTable
        rows={rows}
        rowKey={(r) => `${r.instance}|${r.name}`}
        csvName={`delvecat-analytic-stories${fileStack}.csv`}
        label="Readiness by analytic story"
        columns={[
          { label: "Story", value: (r) => r.name, render: (r) => <>{r.entity ? <Link to={entityPath(r.entity.id)}>{r.name}</Link> : r.name}<StackTag instance={r.instance} /></> },
          { label: "Category", value: (r) => r.category.join(", ") },
          { label: "Can fire", value: (r) => r.works },
          { label: "Ready once enabled", value: (r) => r.enableReady },
          { label: "Blocked", value: (r) => r.blocked },
          { label: "Detections", value: (r) => r.total },
          { label: "Readiness", value: (r) => r.readiness, csv: (r) => (r.total ? Math.round(r.readiness * 100) : ""), csvLabel: "Readiness (%)", render: (r) => (
            r.total ? <Meter value={r.works} max={r.total} label={`${r.works} of ${r.total}`} name={`Readiness of ${r.name}`} />
              : <span className="muted small">No catalogued detection names this story (install or update its ESCU detections)</span>
          ) },
          { label: "Gap", value: (r) => r.total - r.works, title: "Detections in the story that cannot fire yet" },
          { label: "Missing data", value: (r) => r.missingData.join("; "), render: (r) => (r.missingData.length ? <ul className="plain-list small">{r.missingData.map((m) => <li key={m}>{m}</li>)}</ul> : <span className="muted small">none</span>) },
          { label: "Techniques covered", value: (r) => r.techniquesCovered.join(" "), render: (r) => <span className="small">{r.techniquesCovered.join(", ") || <span className="muted">none</span>}{r.techniques.length > r.techniquesCovered.length && <span className="muted"> (of {r.techniques.length})</span>}</span> },
        ]}
      />
    </section>
  );
}

/** Enabled detections that reach no automated response, busiest first. */
export function AutomationGapSection({ catalog, stack, fileStack }: { catalog: Catalog; stack?: string; fileStack: string }) {
  const all = useSliced(() => automationGapSteps(catalog), [catalog]);
  const rows = all?.filter((g) => !stack || g.d.entity.instance === stack);
  return (
    <section id="cov-automation" aria-labelledby="cov-automation-title">
      <h2 id="cov-automation-title">Automation gap</h2>
      <p className="muted small">
        Enabled detections (correlation searches, and saved searches with ATT&CK tags) that reach no SOAR playbook, Send to SOAR or
        other response action, or ES automation rule (the Dependency page's Detections to responses chain, with notable, risk,
        email, chat and webhook actions not counted as a response),
        busiest first: findings a day, or risk events for risk rules. The suggested playbook already handles detections of the same
        analytic story, or runs on a label in its name: a suggestion to check, not a match.
      </p>
      {!rows ? <p className="muted small" role="status">Following each detection's chain…</p> : !rows.length ? <p className="muted small">Every enabled detection reaches an automated response.</p> : (
        <>
        {!rows.some((g) => g.observed) && <p className="muted small" role="note">No firings or risk events were recorded for these (the usage parts of the build were off or saw none), so they are not ranked by how busy they are: in name order.</p>}
        <DataTable
          rows={rows}
          rowKey={(g) => g.d.entity.id}
          csvName={`delvecat-automation-gap${fileStack}.csv`}
          label="Detections with no automated response"
          columns={[
            { label: "Detection", value: (g) => g.d.entity.displayName ?? g.d.entity.name, render: (g) => <><DetectionLink d={g.d} />{g.capped && <div className="muted small">Not certain: its chain was too large to follow to the end</div>}</> },
            { label: "State", value: (g) => STATE_LABELS[g.d.state] },
            { label: "Makes", value: (g) => g.kind },
            { label: "Count", value: (g) => (g.observed ? g.count : ""), render: (g) => (g.observed ? g.count.toLocaleString() : <span className="muted small">not recorded</span>) },
            { label: "Window", value: (g) => (g.window ?? "").replace(/^-/, "last ") },
            { label: "A day", value: (g) => (g.observed ? Math.round(g.perDay * 10) / 10 : ""), render: (g) => (g.observed ? Math.round(g.perDay * 10) / 10 : <span className="muted small">not recorded</span>) },
            { label: "Suggested playbook", value: (g: GapRow) => g.suggestion?.playbook.displayName ?? g.suggestion?.playbook.name ?? "", render: (g) => (
              g.suggestion ? <><Link to={entityPath(g.suggestion.playbook.id)}>{g.suggestion.playbook.displayName ?? g.suggestion.playbook.name}</Link><StackTag instance={g.suggestion.playbook.instance} /><div className="muted small">{g.suggestion.why}</div></> : <span className="muted small">none near</span>
            ) },
          ]}
        />
        </>
      )}
    </section>
  );
}
