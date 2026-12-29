/**
 * The automation gap: enabled detections that reach no automated response (a SOAR playbook,
 * a Send to SOAR or run-playbook action or another adaptive response, or an ES automation
 * rule), ranked by how much they make for analysts to handle; and, for a playbook,
 * the unautomated detections that could route to it. Built on the Dependency page's
 * "Detections to responses" chain, starting from every detection (saved searches with ATT&CK
 * tags too), with the notable, risk, email and chat or webhook actions (bookkeeping and
 * notification, not a response) not counted as ends.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { detectionStatus, isDetection, type DetectionStatus } from "./coverage";
import { CHAINS, followChains, type ChainRow, type ChainTemplate } from "./graphAnalysis";
import { playbookLabels, playbookStarters } from "./soar";
import { storiesOf } from "./storyReadiness";

/** Alert actions that record, notify or bookkeep: reaching one is not a response (a message
 * to a chat channel or a webhook tells someone; it does not act). */
export const NOT_RESPONSE_ACTIONS: ReadonlySet<string> = new Set([
  "notable", "risk", "correlationsearch", "email", "rss", "logevent", "outputtelemetry", "summary_index", "populate_lookup", "lookup",
  "webhook", "slack", "slack_alerts", "slack_webhook_alert", "msteams", "ms_teams_publish_to_channel", "teams", "sms", "twilio",
]);

const base = CHAINS.find((c) => c.id === "detections-response")!;

export const AUTOMATION_CHAIN: ChainTemplate = {
  ...base,
  id: "detections-automation",
  label: "Detections to automated responses",
  // Saved searches with ATT&CK tags are detections too (ESCU on a stack without ES).
  from: [...new Set([...base.from, "savedSearch"])],
  start: isDetection,
  // Not response plans: a plan is linked only to the searches and playbooks its tasks suggest,
  // so reaching one means a suggestion to run a search, not automation.
  to: [...new Set([...base.to, "esAutomationRule"])],
  end: (e) => e.type !== "adaptiveResponseAction" || !NOT_RESPONSE_ACTIONS.has(e.name.toLowerCase()),
  about: "Which detections reach a SOAR playbook, a Send to SOAR or other response action, or an ES automation rule.",
};

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;

function windowDays(w: unknown): number | undefined {
  const m = /^-(\d+)([dh])$/.exec(String(w ?? ""));
  return m ? Number(m[1]) / (m[2] === "h" ? 24 : 1) : undefined;
}

export interface GapRow {
  d: DetectionStatus;
  /** What it makes for analysts: findings (its firings), or risk events for a risk rule. */
  kind: "findings" | "risk events";
  count: number;
  /** Whether its usage was observed at all (usage parts off: no count, not "never fires"). */
  observed: boolean;
  /** A day, over its usage window (the count itself when the window is not known). */
  perDay: number;
  window?: string;
  /** The walk stopped before it was done (a very busy neighbourhood): not certain. */
  capped: boolean;
  /** The nearest existing playbook, by shared analytic story or label: a suggestion. */
  suggestion?: { playbook: Entity; why: string };
}

/** Most detections whose automation gap Home works out itself (one chain walk each); larger
 * catalogs leave it to the Coverage page. */
export const HOME_GAP_MAX = 1500;

const gapCache = new WeakMap<Catalog, GapRow[]>();

/** Enabled detections that reach no automated response, busiest first. Sliced work (it walks
 * the dependency graph once per detection); kept per catalog once done. */
export function* automationGapSteps(catalog: Catalog): Generator<void, GapRow[]> {
  const hit = gapCache.get(catalog);
  if (hit) return hit;
  const rows: ChainRow[] = yield* followChains(catalog, AUTOMATION_CHAIN);
  const pbIndex = playbookIndex(catalog);
  const out: GapRow[] = [];
  for (const r of rows) {
    if (r.ends > 0 || r.start.disabled) continue;
    const d = detectionStatus(catalog, r.start);
    const u = (r.start.usage ?? {}) as { alertFires?: number; alertWindow?: string; riskEvents?: number; riskWindow?: string };
    const risk = props(r.start).rbaRole === "riskOnly" || (!u.alertFires && !!u.riskEvents);
    const raw = risk ? u.riskEvents : u.alertFires;
    const count = raw ?? 0;
    const window = risk ? u.riskWindow : u.alertWindow;
    const days = windowDays(window);
    const suggestion = nearestPlaybook(pbIndex, r.start);
    out.push({
      d, kind: risk ? "risk events" : "findings", count, observed: raw !== undefined && raw !== null, perDay: days ? count / days : count, capped: r.capped,
      ...(window ? { window } : {}), ...(suggestion ? { suggestion } : {}),
    });
  }
  const name = (g: GapRow) => g.d.entity.displayName ?? g.d.entity.name;
  out.sort((a, b) => b.perDay - a.perDay || b.count - a.count || name(a).localeCompare(name(b)));
  gapCache.set(catalog, out);
  return out;
}

/** Words of a name or label, lower case ("brute_force" and "Brute Force" are the same). */
function words(text: string): string[] {
  return text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

/** SOAR labels too general to say what a detection is about. */
const GENERIC_LABELS = new Set(["events", "event", "triage", "default", "noop", "test", "all", "alerts", "notable", "es"]);

interface PlaybookInfo { playbook: Entity; stories: Set<string>; labels: string[][]; starters: Set<string> }

const indexCache = new WeakMap<Catalog, PlaybookInfo[]>();

/** Each (non-input) playbook with the analytic stories of the detections that start it and
 * its specific labels' words. */
function playbookIndex(catalog: Catalog): PlaybookInfo[] {
  let idx = indexCache.get(catalog);
  if (idx) return idx;
  idx = [];
  for (const pb of catalog.ofType("soarPlaybook")) {
    if (pb.disabled || props(pb).playbookType === "input") continue;
    const st = playbookStarters(catalog, pb);
    const starters = st.items.filter((x) => x.type === "correlationSearch" || x.type === "savedSearch");
    const stories = new Set(starters.flatMap(storiesOf));
    const labels = playbookLabels(pb).filter((l) => !GENERIC_LABELS.has(l.toLowerCase())).map(words).filter((w) => w.length && w.some((x) => x.length >= 4));
    idx.push({ playbook: pb, stories, labels, starters: new Set(starters.map((x) => x.id)) });
  }
  indexCache.set(catalog, idx);
  return idx;
}

/** Why a playbook suits a detection: a story of its starters the detection is in, or a label
 * whose words are all in the detection's name or stories. */
function fit(info: PlaybookInfo, d: Entity): string | undefined {
  if (info.starters.has(d.id)) return undefined;
  const stories = storiesOf(d);
  const shared = stories.find((s) => info.stories.has(s));
  if (shared) return `Story: ${shared}`;
  const have = new Set(words([d.displayName ?? d.name, ...stories].join(" ")));
  const label = info.labels.find((l) => l.every((w) => have.has(w)));
  return label ? `Label: ${label.join("_")}` : undefined;
}

function nearestPlaybook(idx: PlaybookInfo[], d: Entity): GapRow["suggestion"] {
  const byStory: GapRow["suggestion"][] = [], byLabel: GapRow["suggestion"][] = [];
  for (const info of idx) {
    const why = fit(info, d);
    if (why) (why.startsWith("Story") ? byStory : byLabel).push({ playbook: info.playbook, why });
  }
  return byStory[0] ?? byLabel[0];
}

/** For a playbook page: unautomated detections that could route to it (same analytic story
 * as what starts it, or a label of its in their name or stories). Suggestions only. */
export function routeHere(catalog: Catalog, gap: GapRow[], pb: Entity): { row: GapRow; why: string }[] {
  const info = playbookIndex(catalog).find((x) => x.playbook.id === pb.id);
  if (!info) return [];
  return gap.flatMap((row) => { const why = fit(info, row.d.entity); return why ? [{ row, why }] : []; });
}
