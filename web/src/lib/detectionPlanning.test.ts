/** Detection planning: tuning (filter macros), Enable next, readiness by analytic story and
 * the automation gap. */
import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { coverage, detectionStatus, type AttackData } from "./coverage";
import { detectionRows, navigatorLayer } from "./attackExport";
import { ENABLE_READY_COLOUR, enableNext, enableReadyLayer, isEnableReady, techniquesGained } from "./enableNext";
import { storyDetections, storyReadiness } from "./storyReadiness";
import { AUTOMATION_CHAIN, automationGapSteps, routeHere } from "./automationGap";
import { finish } from "./sliced";
import { FACETS } from "./search";
import { classifyFilter, filterFacet, filterMacroOf, pickFilter, snakeName, tunedWord, tuningOf } from "./tuning";

const attack: AttackData = {
  attribution: "test",
  tactics: [
    { id: "TA0006", shortname: "credential-access", name: "Credential Access" },
    { id: "TA0003", shortname: "persistence", name: "Persistence" },
  ],
  techniques: [
    { id: "T1110", name: "Brute Force", tactics: ["credential-access"] },
    { id: "T1110.001", name: "Password Guessing", tactics: ["credential-access"], parent: "T1110" },
    { id: "T1098", name: "Account Manipulation", tactics: ["persistence"] },
    { id: "T1053", name: "Scheduled Task/Job", tactics: ["persistence"] },
  ],
};

const e = (id: string, type: Entity["type"], extra: Partial<Entity> = {}): Entity => ({
  id, type, name: id.split(":").pop()!.split("/").pop()!, product: "splunk", instance: "i", ...extra,
});
const det = (name: string, mitre: string[], props: Record<string, unknown> = {}, extra: Partial<Entity> = {}) =>
  e(`i:correlationSearch:es/${name}`, "correlationSearch", { properties: { mitreAttack: mitre, ...props }, ...extra });

const entities: Entity[] = [
  e("i:index:auth", "index", { properties: { observed: { totalEventCount: 10 } } }),
  e("i:index:empty", "index", { properties: { observed: { totalEventCount: 0 } } }),
  e("i:sourcetype:wineventlog", "sourcetype", { properties: { observed: { eventCount: 480, window: "-24h" } } }),
  e("i:dataModel:cim/Authentication", "dataModel", { name: "Authentication", properties: { accelerated: false } }),
  e("i:macro:es/brute_filter", "macro", { name: "brute_filter", properties: { definition: "search NOT src IN (scanner)" } }),
  e("i:macro:es/admin_added_filter", "macro", { name: "admin_added_filter", properties: { definition: "search *" } }),
  e("i:lookup:es/scanners", "lookup", { name: "scanners" }),
  e("i:analyticStory:Brute", "analyticStory", { name: "Brute", properties: { category: ["Adversary Tactics"] } }),
  det("brute", ["T1110.001"], { analyticStories: ["Brute"], createsRisk: true, riskObjects: [{ type: "user", score: 20 }], throttle: { period: "1h", fields: ["src"] } },
    { usage: { alertFires: 300, alertWindow: "-30d" } }),
  // Disabled, data there: enable-ready, and on a technique and tactic nothing covers.
  det("admin_added", ["T1098"], { analyticStories: ["Brute", "Persistence"], howToImplement: "Collect EventCode 4732.", knownFalsePositives: "Help desk." }, { disabled: true }),
  // Disabled and no data: not ready.
  det("task", ["T1053"], { analyticStories: ["Persistence"] }, { disabled: true }),
  // Disabled, reads summaries of an unaccelerated data model: not ready.
  det("dm", ["T1053"], {}, { disabled: true, lineage: { summariesOnly: ["Authentication.Authentication"] } } as Partial<Entity>),
  // Enabled, fires, reaches only the notable action: the automation gap.
  det("noisy", ["T1110"], { analyticStories: ["Brute"] }, { usage: { alertFires: 900, alertWindow: "-30d" } }),
  // Enabled, risk only, reaches the risk action only.
  det("risky", ["T1110"], { rbaRole: "riskOnly" }, { usage: { riskEvents: 70, riskWindow: "-7d" } }),
  // Enabled and automated through an ES automation rule.
  det("ruled", ["T1110"], {}, { usage: { alertFires: 5000, alertWindow: "-30d" } }),
  e("i:adaptiveResponseAction:notable", "adaptiveResponseAction", { name: "notable" }),
  e("i:adaptiveResponseAction:risk", "adaptiveResponseAction", { name: "risk" }),
  e("i:adaptiveResponseAction:sendtophantom", "adaptiveResponseAction", { name: "sendtophantom" }),
  e("i:esAutomationRule:enrich", "esAutomationRule", { name: "enrich" }),
  e("i:riskFactor:vip", "riskFactor", { name: "vip", properties: { riskObjectType: "user" } }),
  e("i:riskFactor:hosts", "riskFactor", { name: "hosts", properties: { riskObjectType: "system" } }),
  e("i:esSuppression:mute", "esSuppression", { name: "mute", properties: { detections: ["brute"], wholeDetection: false } }),
  e("s:soarLabel:brute_force", "soarLabel", { name: "brute_force", instance: "s" }),
  e("s:soarPlaybook:local/brute_force_response", "soarPlaybook", { name: "brute_force_response", instance: "s", properties: { labels: ["brute_force"] } }),
  e("s:soarPlaybook:local/phishing", "soarPlaybook", { name: "phishing", instance: "s", properties: { labels: ["phishing"] } }),
];
const id = (n: string) => `i:correlationSearch:es/${n}`;
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "Prod", kind: "splunkEnterprise" }, { id: "s", name: "SOAR", kind: "soar" }],
  entities,
  edges: [
    { from: "i:sourcetype:wineventlog", to: "i:index:auth", type: "feeds" },
    { from: "i:dataModel:cim/Authentication", to: "i:index:auth", type: "reads" },
    ...["brute", "admin_added", "noisy", "risky", "ruled", "dm"].map((n) => ({ from: id(n), to: "i:index:auth", type: "reads" as const })),
    { from: id("dm"), to: "i:dataModel:cim/Authentication", type: "reads" },
    { from: id("task"), to: "i:index:empty", type: "reads" },
    { from: id("brute"), to: "i:macro:es/brute_filter", type: "uses" },
    { from: "i:macro:es/brute_filter", to: "i:lookup:es/scanners", type: "reads" },
    { from: id("admin_added"), to: "i:macro:es/admin_added_filter", type: "uses" },
    { from: id("brute"), to: "i:adaptiveResponseAction:sendtophantom", type: "triggers" },
    { from: id("brute"), to: "s:soarLabel:brute_force", type: "triggers" },
    { from: "s:soarLabel:brute_force", to: "s:soarPlaybook:local/brute_force_response", type: "triggers" },
    { from: id("noisy"), to: "i:adaptiveResponseAction:notable", type: "triggers" },
    { from: id("risky"), to: "i:adaptiveResponseAction:risk", type: "triggers" },
    { from: "i:esAutomationRule:enrich", to: id("ruled"), type: "uses" },
  ],
};
const c = new Catalog(bundle);
const ent = (n: string) => c.byId.get(id(n))!;

describe("filter macros and tuning", () => {
  it("classifies definitions as the build does", () => {
    expect(["search *", "", " | search  * ", "where true()"].map(classifyFilter)).toEqual(["default", "default", "default", "default"]);
    expect(["search NOT *", "| where false()", "search 1=0", "where 1==0", "head 0"].map(classifyFilter)).toEqual(Array(5).fill("dropsAll"));
    expect(classifyFilter("search NOT user=svc")).toBe("tuned");
    expect(snakeName("ESCU - Windows User Added To Admin Group")).toBe("windows_user_added_to_admin_group");
    expect(snakeName("Access - Excessive Failed Logins - Rule")).toBe("access_excessive_failed_logins");
    expect(pickFilter("ESCU - Brute", ["x_filter", "brute_filter"])).toBe("brute_filter");
    expect(pickFilter("ESCU - Brute", ["secops_only_filter"])).toBeUndefined();
  });

  it("finds a detection's filter macro, its state and the lookups it reads", () => {
    const f = filterMacroOf(c, ent("brute"))!;
    expect(f).toMatchObject({ name: "brute_filter", state: "tuned", definition: "search NOT src IN (scanner)" });
    expect(f.lookups.map((l) => l.name)).toEqual(["scanners"]);
    expect(filterMacroOf(c, ent("admin_added"))?.state).toBe("default");
    expect(filterMacroOf(c, ent("noisy"))).toBeUndefined();
    expect(tunedWord(f)).toBe("Yes");
    expect(tunedWord(filterMacroOf(c, ent("admin_added")))).toBe("No (default filter)");
    expect(tunedWord(undefined)).toBe("");
  });

  it("prefers the state the build recorded, and says missing for a macro not in the catalog", () => {
    const stored = det("stored", ["T1110"], { filterMacro: { name: "stored_filter", state: "dropsAll" } });
    const missing = det("gone", ["T1110"], {}, { lineage: { unresolved: ["macro:gone_filter"] } });
    const cat = new Catalog({ ...bundle, entities: [...entities, stored, missing] });
    expect(filterMacroOf(cat, cat.byId.get(stored.id)!)?.state).toBe("dropsAll");
    expect(filterMacroOf(cat, cat.byId.get(missing.id)!)).toMatchObject({ name: "gone_filter", state: "missing" });
    expect(filterFacet(stored)).toEqual(["excludes everything"]);
    expect(filterFacet(missing)).toEqual(["no filter macro"]);
    expect(filterFacet(e("i:index:x", "index"))).toEqual([]);
    expect(FACETS.filterMacro(stored)).toEqual(["excludes everything"]);
    expect(FACETS.analyticStory(ent("admin_added"))).toEqual(["Brute", "Persistence"]);
  });

  it("brings the suppressions, throttling and risk factors together", () => {
    const t = tuningOf(c, ent("brute"));
    expect(t.filter?.name).toBe("brute_filter");
    expect(t.mutedBy.map((m) => [m.entity.name, m.whole])).toEqual([["mute", false]]);
    expect(t.throttle).toEqual({ period: "1h", fields: ["src"] });
    expect(t.riskFactors.map((r) => r.name)).toEqual(["vip"]);
    expect(tuningOf(c, ent("noisy"))).toEqual({ mutedBy: [], riskFactors: [] });
  });

  it("adds a Tuned column to the detections CSV when asked", () => {
    const cov = coverage(c, attack);
    const rows = detectionRows(cov.detections, (x) => x, (d) => tunedWord(filterMacroOf(c, d.entity)));
    expect(rows[0].at(-1)).toBe("Tuned");
    expect(rows.find((r) => r[0] === "brute")?.at(-1)).toBe("Yes");
    expect(detectionRows(cov.detections, (x) => x)[0]).not.toContain("Tuned");
  });
});

describe("Enable next", () => {
  const cov = coverage(c, attack);
  it("lists disabled detections only their switch stops, ranked by what they add", () => {
    const list = enableNext(c, cov);
    expect(list.map((x) => x.d.entity.name)).toEqual(["admin_added"]);
    const [a] = list;
    expect(a.newTechniques).toEqual(["T1098"]);
    expect(a.newTactics).toEqual(["Persistence"]);
    expect(a.stories).toEqual([{ name: "Brute", working: 2, total: 3 }, { name: "Persistence", working: 0, total: 2 }]);
    expect(a.completes).toEqual(["Brute"]);
    expect(a.feeds).toMatchObject({ sourcetypes: ["wineventlog"], eventsPerDay: 480 });
    expect(a.howToImplement).toBe("Collect EventCode 4732.");
    expect(isEnableReady(c, detectionStatus(c, ent("task")))).toBe(false);
    expect(isEnableReady(c, detectionStatus(c, ent("dm")))).toBe(false);
    expect([...techniquesGained(list)]).toEqual(["T1098"]);
  });

  it("marks enable-ready techniques in blue on a Navigator layer", () => {
    const layer = enableReadyLayer(navigatorLayer(cov, attack, "x"), enableNext(c, cov), attack);
    expect(layer.techniques.find((t) => t.techniqueID === "T1098")?.color).toBe(ENABLE_READY_COLOUR);
    expect(layer.techniques.find((t) => t.techniqueID === "T1110.001")?.color).not.toBe(ENABLE_READY_COLOUR);
    expect(layer.legendItems.at(-1)?.color).toBe(ENABLE_READY_COLOUR);
  });
});

describe("readiness by analytic story", () => {
  const cov = coverage(c, attack);
  it("counts each story's detections that can fire, are ready once enabled, or are blocked", () => {
    const rows = storyReadiness(c, cov.detections);
    const brute = rows.find((r) => r.name === "Brute")!;
    expect([brute.works, brute.enableReady, brute.blocked, brute.total]).toEqual([2, 1, 0, 3]);
    expect(brute.category).toEqual(["Adversary Tactics"]);
    expect(brute.entity?.id).toBe("i:analyticStory:Brute");
    expect(brute.techniquesCovered).toEqual(["T1110"]);
    const persistence = rows.find((r) => r.name === "Persistence")!;
    expect([persistence.works, persistence.enableReady, persistence.blocked]).toEqual([0, 1, 1]);
    expect(persistence.missingData).toEqual(["empty (index)"]);
    // The biggest gap first.
    expect(rows[0].name).toBe("Persistence");
  });

  it("gives a story page each detection's state and blocker", () => {
    const list = storyDetections(c, c.byId.get("i:analyticStory:Brute")!);
    expect(list.map((x) => [x.entity.name, x.state])).toEqual([["brute", "works"], ["noisy", "works"], ["admin_added", "enableReady"]]);
    expect(list[2].blocker).toMatch(/Disabled/);
  });
});

describe("automation gap", () => {
  it("lists enabled detections that reach no automated response, busiest first", () => {
    const gap = finish(automationGapSteps(c));
    expect(gap.map((g) => g.d.entity.name)).toEqual(["noisy", "risky"]);
    expect(gap[0]).toMatchObject({ kind: "findings", count: 900, perDay: 30, window: "-30d" });
    expect(gap[1]).toMatchObject({ kind: "risk events", count: 70, perDay: 10 });
    // The same work is not done twice for a catalog.
    expect(finish(automationGapSteps(c))).toBe(gap);
    expect(AUTOMATION_CHAIN.end?.(c.byId.get("i:adaptiveResponseAction:notable")!)).toBe(false);
    expect(AUTOMATION_CHAIN.end?.(c.byId.get("i:adaptiveResponseAction:sendtophantom")!)).toBe(true);
  });

  it("suggests a playbook by shared story or label, and lists the detections that could route to one", () => {
    const gap = finish(automationGapSteps(c));
    expect(gap[0].suggestion?.playbook.name).toBe("brute_force_response");
    expect(gap[0].suggestion?.why).toBe("Story: Brute");
    expect(gap[1].suggestion).toBeUndefined();
    const here = routeHere(c, gap, c.byId.get("s:soarPlaybook:local/brute_force_response")!);
    expect(here.map((x) => x.row.d.entity.name)).toEqual(["noisy"]);
    expect(routeHere(c, gap, c.byId.get("s:soarPlaybook:local/phishing")!)).toEqual([]);
  });

  it("matches a playbook label in a detection's name", () => {
    const bf = det("Brute Force Spray", ["T1110"], {}, { usage: { alertFires: 3, alertWindow: "-1d" } });
    const cat = new Catalog({ ...bundle, entities: [...entities, bf], edges: [...bundle.edges, { from: bf.id, to: "i:index:auth", type: "reads" }] });
    const row = finish(automationGapSteps(cat)).find((g) => g.d.entity.id === bf.id)!;
    expect(row.suggestion).toMatchObject({ why: "Label: brute_force" });
  });
});
