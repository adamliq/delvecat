import { useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { loadAttack, type Coverage } from "../lib/coverage";
import { navigatorLayer } from "../lib/attackExport";
import { downloadText, toCsv } from "../lib/health";
import { entityPath } from "../lib/routes";
import { STORY_STATE_LABELS, storyDetections, type StoryDetectionState } from "../lib/storyReadiness";
import { StackTag } from "./StackTag";
import "./StoryDetections.css";

const TONE: Record<StoryDetectionState, string> = { works: "status-good", enableReady: "status-info", blocked: "status-warning" };
const MARK: Record<StoryDetectionState, string> = { works: "✓", enableReady: "○", blocked: "!" };

const fileName = (s: string) => s.replace(/[^\w.-]+/g, "_");

/** An analytic story's detections, each with whether it can fire, would once enabled, or is
 * blocked (and by what); the enable-ready names as CSV, and a Navigator layer of the story. */
export function StoryDetections({ catalog, story }: { catalog: Catalog; story: Entity }) {
  const list = storyDetections(catalog, story);
  const [error, setError] = useState<string | null>(null);
  const count = (s: StoryDetectionState) => list.filter((x) => x.state === s).length;
  const ready = list.filter((x) => x.state === "enableReady");
  const downloadReady = () => downloadText(`delvecat-enable-ready-${fileName(story.name)}.csv`, toCsv([["Detection", "App"], ...ready.map((x) => [x.entity.displayName ?? x.entity.name, x.entity.app ?? ""])]));
  const downloadLayer = () => {
    loadAttack().then((attack) => {
      const cov = { detections: list.map((x) => x.status), columns: [], topLevelTotal: 0, topLevelCovered: 0, topLevelWeak: 0, unknownTechniques: [] } as Coverage;
      const layer = navigatorLayer(cov, attack, `Delvecat: ${story.name}`);
      downloadText(`delvecat-attack-layer-${fileName(story.name)}.json`, JSON.stringify(layer, null, 2), "application/json");
      setError(null);
    }, (e: Error) => setError(e.message));
  };
  return (
    <section aria-labelledby="story-detections-title">
      <h2 id="story-detections-title">Detections in this story</h2>
      <p className="muted small">Detections that name this story: {count("works")} of {list.length} can fire{count("enableReady") ? `, ${count("enableReady")} would once enabled` : ""}{count("blocked") ? `, ${count("blocked")} blocked` : ""}.</p>
      {list.length ? (
        <>
          <ul className="plain-list story-detections">
            {list.map((x) => (
              <li key={x.entity.id}>
                <span className={`status-label ${TONE[x.state]}`}>{MARK[x.state]} {STORY_STATE_LABELS[x.state]}</span>{" "}
                <Link to={entityPath(x.entity.id)}>{x.entity.displayName ?? x.entity.name}</Link><StackTag instance={x.entity.instance} />
                {x.blocker && <div className="muted small">{x.blocker}</div>}
              </li>
            ))}
          </ul>
          <p className="small">
            {ready.length > 0 && <><button type="button" className="btn btn-small" onClick={downloadReady}>Enable the ready ones (CSV of {ready.length} name{ready.length === 1 ? "" : "s"})</button>{" "}</>}
            <button type="button" className="btn btn-small" onClick={downloadLayer} title="Open it in MITRE's ATT&CK Navigator">Download Navigator layer of this story</button>{" "}
            <Link to="/coverage?at=stories">Readiness of every story</Link>
          </p>
          {error && <p className="error small">{error}</p>}
        </>
      ) : <p className="muted small">None found in the catalog.</p>}
    </section>
  );
}
