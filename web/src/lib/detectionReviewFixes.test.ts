/** Review fixes to detection planning: the automation gap from saved-search detections too,
 * with no response plan or chat action counted as a response; Enable next checking summaries
 * and the owner's access; story readiness naming what blocks a disabled detection, reading
 * its data through macros, and listing stories no detection names; the filter facet. */
import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { detectionStatus } from "./coverage";
import { AUTOMATION_CHAIN, automationGapSteps } from "./automationGap";
import { disabledBlocker, isEnableReady, ownerCannotSearch, summariesBlocked } from "./enableNext";
import { storyDetections, storyReadiness } from "./storyReadiness";
import { finish } from "./sliced";
import { FILTER_FACET, filterFacet } from "./tuning";

const e = (id: string, type: Entity["type"], extra: Partial<Entity> = {}): Entity => ({
  id, type, name: id.split(":").pop()!.split("/").pop()!, product: "splunk", instance: "i", ...extra,
});
const cs = (name: string, extra: Partial<Entity> = {}, props: Record<string, unknown> = {}) =>
  e(`i:correlationSearch:es/${name}`, "correlationSearch", { properties: { mitreAttack: ["T1110"], ...props }, ...extra });
const ss = (name: string, props: Record<string, unknown> = {}, extra: Partial<Entity> = {}) =>
  e(`i:savedSearch:escu/${name}`, "savedSearch", { properties: props, ...extra });
const id = (n: string) => `i:correlationSearch:es/${n}`;

const entities: Entity[] = [
  e("i:index:auth", "index", { properties: { observed: { totalEventCount: 10 } } }),
  e("i:index:secret", "index", { properties: { observed: { totalEventCount: 10 } } }),
  e("i:index:empty2", "index", { properties: { observed: { totalEventCount: 0 } } }),
  e("i:sourcetype:st0", "sourcetype", { properties: { observed: { eventCount: 0 } } }),
  e("i:sourcetype:stnull", "sourcetype", {}),
  e("i:macro:es/blind_macro", "macro", { name: "blind_macro" }),
  e("i:dataModel:cim/Endpoint", "dataModel", { name: "Endpoint", properties: { accelerated: false } }),
  e("i:dataModel:cim/Network", "dataModel", { name: "Network", properties: { accelerated: false } }),
  e("i:accelerationSummary:Network", "accelerationSummary", { properties: { dataModel: "Network" } }),
  e("i:role:analyst", "role", { name: "analyst", properties: { srchIndexesAllowed: ["auth"] } }),
  e("i:role:wide", "role", { name: "wide", properties: { srchIndexesAllowed: ["*"], srchIndexesDisallowed: ["secret"] } }),
  e("i:user:pat", "user", { name: "pat", properties: { roles: ["analyst"] } }),
  e("i:user:sam", "user", { name: "sam", properties: { roles: ["wide"] } }),
  e("i:user:ghost", "user", { name: "ghost", properties: { roles: ["nosuchrole"] } }),
  e("i:analyticStory:Lonely", "analyticStory", { name: "Lonely", properties: { category: ["Malware"] } }),
  // Disabled, summaries only of an unaccelerated model: blocked, and the page says why.
  cs("dm_off", { disabled: true, lineage: { summariesOnly: ["Endpoint.Processes"] } } as Partial<Entity>, { analyticStories: ["Models"] }),
  // ...of a model with a summary Splunk keeps (accelerated=false): accelerated, so ready.
  cs("dm_summary", { disabled: true, lineage: { summariesOnly: ["Network.All_Traffic"] } } as Partial<Entity>),
  // Disabled, owner may not search what it reads: not ready.
  cs("owner_denied", { disabled: true, owner: "pat" }, { search: "index=auth OR index=secret" }),
  cs("owner_ok", { disabled: true, owner: "pat" }, { search: "index=auth" }),
  // A wildcard: only the indexes it names must be readable.
  cs("owner_wild", { disabled: true, owner: "pat" }, { search: "index=auth* | stats count" }),
  // A disallow wins over the role's own allow.
  cs("owner_disallowed", { disabled: true, owner: "sam" }, { search: "index=secret" }),
  // A role the catalog lacks: not judged.
  cs("owner_unknown", { disabled: true, owner: "ghost" }, { search: "index=secret" }),
  // Enabled, reads its data through a macro only: an empty index and a sourcetype with none.
  cs("blind", {}, { analyticStories: ["Blind"] }),
  // A saved-search detection (ESCU on a stack without ES) reaching only a webhook.
  ss("escu_detection", { mitreAttack: ["T1110"] }, { usage: { alertFires: 30, alertWindow: "-30d" } }),
  // A plain saved search: no detection, not in the gap.
  ss("report"),
  // A correlation search a response plan names as an investigative search: still a gap.
  cs("in_plan", {}, {}),
  e("i:adaptiveResponseAction:webhook", "adaptiveResponseAction", { name: "webhook" }),
  e("i:responseTemplate:plan", "responseTemplate", { name: "plan" }),
];

const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "Prod", kind: "splunkEnterprise" }],
  entities,
  edges: [
    { from: id("dm_off"), to: "i:index:auth", type: "reads" },
    { from: id("dm_summary"), to: "i:index:auth", type: "reads" },
    { from: id("dm_summary"), to: "i:dataModel:cim/Network", type: "reads" },
    ...["owner_denied", "owner_ok", "owner_wild", "owner_disallowed", "owner_unknown"].map((n) => ({ from: id(n), to: "i:index:auth", type: "reads" as const })),
    ...["owner_denied", "owner_wild", "owner_disallowed", "owner_unknown"].map((n) => ({ from: id(n), to: "i:index:secret", type: "reads" as const })),
    { from: id("blind"), to: "i:macro:es/blind_macro", type: "uses" },
    { from: "i:macro:es/blind_macro", to: "i:index:empty2", type: "reads" },
    { from: "i:sourcetype:st0", to: "i:index:empty2", type: "feeds" },
    { from: "i:sourcetype:stnull", to: "i:index:empty2", type: "feeds" },
    { from: "i:savedSearch:escu/escu_detection", to: "i:index:auth", type: "reads" },
    { from: "i:savedSearch:escu/escu_detection", to: "i:adaptiveResponseAction:webhook", type: "triggers" },
    { from: "i:responseTemplate:plan", to: id("in_plan"), type: "uses" },
  ],
};
const c = new Catalog(bundle);
const st = (n: string) => detectionStatus(c, c.byId.get(id(n))!);

describe("automation gap", () => {
  const gap = finish(automationGapSteps(c));
  const names = gap.map((g) => g.d.entity.name);

  it("starts from saved-search detections too, and not from plain saved searches", () => {
    expect(names).toContain("escu_detection");
    expect(names).not.toContain("report");
    expect(AUTOMATION_CHAIN.from).toContain("savedSearch");
  });

  it("counts neither a webhook nor a response plan as a response", () => {
    expect(AUTOMATION_CHAIN.end?.(c.byId.get("i:adaptiveResponseAction:webhook")!)).toBe(false);
    expect(AUTOMATION_CHAIN.to).not.toContain("responseTemplate");
    expect(names).toContain("in_plan");
  });

  it("tells a detection with no usage recorded from one that never fires", () => {
    const row = (n: string) => gap.find((g) => g.d.entity.name === n)!;
    expect(row("escu_detection")).toMatchObject({ observed: true, count: 30, perDay: 1 });
    expect(row("in_plan")).toMatchObject({ observed: false, count: 0 });
  });
});

describe("enable next", () => {
  it("counts a data model with an acceleration summary as accelerated", () => {
    expect(summariesBlocked(c, st("dm_off"))).toBe("Endpoint");
    expect(summariesBlocked(c, st("dm_summary"))).toBeUndefined();
    expect(isEnableReady(c, st("dm_summary"))).toBe(true);
    expect(isEnableReady(c, st("dm_off"))).toBe(false);
  });

  it("checks that the owner may search what it reads", () => {
    expect(ownerCannotSearch(c, st("owner_denied"))).toEqual(["secret"]);
    expect(isEnableReady(c, st("owner_denied"))).toBe(false);
    expect(disabledBlocker(c, st("owner_denied"))).toContain("may search index secret");
    expect(disabledBlocker(c, st("owner_denied"))).not.toContain("pat");
    expect(ownerCannotSearch(c, st("owner_ok"))).toEqual([]);
    expect(isEnableReady(c, st("owner_ok"))).toBe(true);
    expect(ownerCannotSearch(c, st("owner_wild"))).toEqual([]);
    expect(ownerCannotSearch(c, st("owner_disallowed"))).toEqual(["secret"]);
    expect(ownerCannotSearch(c, st("owner_unknown"))).toEqual([]);
  });
});

describe("story readiness", () => {
  it("names an unaccelerated data model as what blocks a disabled detection", () => {
    const story = e("i:analyticStory:Models", "analyticStory", { name: "Models" });
    const [row] = storyDetections(c, story);
    expect(row.state).toBe("blocked");
    expect(row.blocker).toContain("Endpoint, which is not accelerated");
    const models = storyReadiness(c, [st("dm_off")]).find((r) => r.name === "Models")!;
    expect(models.missingData).toContain("Endpoint (data model, not accelerated)");
  });

  it("finds the empty data a detection reads through a macro, not a sourcetype with no counts", () => {
    const blind = storyReadiness(c, [st("blind")]).find((r) => r.name === "Blind")!;
    expect(blind.missingData).toContain("empty2 (index)");
    expect(blind.missingData).toContain("st0 (sourcetype)");
    expect(blind.missingData).not.toContain("stnull (sourcetype)");
  });

  it("lists a story no detection names, last", () => {
    const rows = storyReadiness(c, [st("blind")], "i");
    const lonely = rows.find((r) => r.name === "Lonely")!;
    expect(lonely).toMatchObject({ total: 0, works: 0, category: ["Malware"] });
    expect(rows[rows.length - 1].name).toBe("Lonely");
    expect(storyReadiness(c, [st("blind")], "other").some((r) => r.name === "Lonely")).toBe(false);
  });
});

describe("filter macro facet", () => {
  it("works the state out from lineage when the build did not record it", () => {
    const macro = e("j:macro:es/old_filter", "macro", { instance: "j", name: "old_filter", properties: { definition: "search NOT user=svc" } });
    const old = e("j:correlationSearch:es/old", "correlationSearch", { instance: "j", properties: { mitreAttack: ["T1110"] } });
    const odd = e("j:correlationSearch:es/odd", "correlationSearch", { instance: "j", properties: { mitreAttack: ["T1110"], filterMacro: { name: "x_filter", state: "toString" } } });
    const cat = new Catalog({ ...bundle, instances: [{ id: "j", name: "Old", kind: "splunkEnterprise" }], entities: [macro, old, odd], edges: [{ from: old.id, to: macro.id, type: "uses" }] });
    expect(filterFacet(old)).toEqual([FILTER_FACET.none]);
    expect(filterFacet(old, cat)).toEqual([FILTER_FACET.tuned]);
    // An inherited key is no state.
    expect(filterFacet(odd)).toEqual([FILTER_FACET.none]);
  });
});
