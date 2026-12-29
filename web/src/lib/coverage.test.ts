import { afterEach, describe, expect, it, vi } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { coverage, dataModelCoverage, detectionStatus, loadAttack, resetAttackCache, type AttackData } from "./coverage";

const attack: AttackData = {
  attribution: "test",
  tactics: [
    { id: "TA0006", shortname: "credential-access", name: "Credential Access" },
    { id: "TA0002", shortname: "execution", name: "Execution" },
  ],
  techniques: [
    { id: "T1110", name: "Brute Force", tactics: ["credential-access"] },
    { id: "T1110.001", name: "Password Guessing", tactics: ["credential-access"], parent: "T1110" },
    { id: "T1003", name: "OS Credential Dumping", tactics: ["credential-access"] },
    { id: "T1059", name: "Command and Scripting Interpreter", tactics: ["execution"] },
    { id: "T1059.001", name: "PowerShell", tactics: ["execution"], parent: "T1059" },
  ],
};

const e = (id: string, type: Entity["type"], extra: Partial<Entity> = {}): Entity => ({
  id, type, name: id.split(":").pop()!.split("/").pop()!, product: "splunk", instance: "i", ...extra,
});
const det = (name: string, mitre: string[], extra: Partial<Entity> = {}) =>
  e(`i:correlationSearch:es/${name}`, "correlationSearch", { properties: { mitreAttack: mitre }, ...extra });

const entities: Entity[] = [
  e("i:index:auth", "index", { properties: { observed: { totalEventCount: 10 } } }),
  e("i:index:empty", "index", { properties: { observed: { totalEventCount: 0 } } }),
  e("i:dataModel:cim/Authentication", "dataModel", { name: "Authentication", properties: { accelerated: true } }),
  det("brute", ["T1110.001"]),
  det("dump", ["T1003"], { disabled: true }),
  det("ps", ["T1059.001"], { lineage: { unresolved: ["dataModel:Endpoint"] } }),
  det("quiet", ["T1003", "T9999"]),
];
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
  entities,
  edges: [
    { from: "i:dataModel:cim/Authentication", to: "i:index:auth", type: "reads" },
    { from: "i:correlationSearch:es/brute", to: "i:dataModel:cim/Authentication", type: "reads" },
    { from: "i:correlationSearch:es/quiet", to: "i:index:empty", type: "reads" },
  ],
};
const c = new Catalog(bundle);

describe("coverage", () => {
  it("classifies why a detection can or cannot fire", () => {
    const states = Object.fromEntries(c.entities.filter((x) => x.type === "correlationSearch")
      .map((x) => [x.name, detectionStatus(c, x).state]));
    expect(states).toEqual({ brute: "ready", dump: "disabled", ps: "broken", quiet: "noData" });
  });

  it("agrees with Health: a detection with a critical blind-search finding cannot fire", () => {
    const blind = det("blind", ["T1110"], { health: { status: "critical", checks: [{ check: "blindSearch", status: "critical", message: "index notable is empty" }] } } as Partial<Entity>);
    const warnOnly = det("warn", ["T1110"], { health: { status: "warning", checks: [{ check: "blindSearch", status: "warning", message: "one index empty" }] } } as Partial<Entity>);
    const cat = new Catalog({ ...bundle, entities: [...entities, blind, warnOnly], edges: [...bundle.edges,
      { from: blind.id, to: "i:index:auth", type: "reads" }, { from: warnOnly.id, to: "i:index:auth", type: "reads" }] });
    const s = detectionStatus(cat, cat.byId.get(blind.id)!);
    expect(s.state).toBe("failing");
    expect(s.reasons).toEqual([{ check: "blindSearch", message: "index notable is empty" }]);
    expect(detectionStatus(cat, cat.byId.get(warnOnly.id)!).state).toBe("ready");
  });

  it("counts an owner who may not search the detection's index as a blocker", () => {
    const denied = det("denied", ["T1110"], { owner: "bob", health: { status: "critical", checks: [{ check: "ownerCannotSearch", status: "critical", message: "Its owner bob has no role that may search index auth" }] } } as Partial<Entity>);
    const cat = new Catalog({ ...bundle, entities: [...entities, denied], edges: [...bundle.edges, { from: denied.id, to: "i:index:auth", type: "reads" }] });
    const s = detectionStatus(cat, cat.byId.get(denied.id)!);
    expect(s.state).toBe("failing");
    expect(s.reasons?.map((r) => r.check)).toEqual(["ownerCannotSearch"]);
  });

  it("rolls sub-techniques up and grades cells", () => {
    const cov = coverage(c, attack);
    const cells = Object.fromEntries(cov.columns.flatMap((col) => col.cells).map((x) => [x.id, [x.state, x.detections.length]]));
    expect(cells).toEqual({ T1110: ["covered", 1], T1003: ["weak", 2], T1059: ["weak", 1] });
    expect([cov.topLevelCovered, cov.topLevelWeak, cov.topLevelTotal]).toEqual([1, 2, 3]);
    expect(cov.unknownTechniques).toEqual(["T9999"]);
    expect(cov.columns.map((col) => col.cells.length)).toEqual([2, 1]);
  });

  it("reports data models detections rely on, including missing ones", () => {
    const models = dataModelCoverage(c, coverage(c, attack).detections);
    expect(models.map((m) => [m.name, Boolean(m.entity), m.hasData, m.accelerated])).toEqual([
      ["Authentication", true, true, true],
      ["Endpoint", false, false, false],
    ]);
  });

  it("keeps each stack's data models apart", () => {
    const on = (inst: string) => {
      const x = (id: string, type: Entity["type"], extra: Partial<Entity> = {}) => e(`${inst}:${type}:${id}`, type, { instance: inst, ...extra });
      return [
        x("cim/Authentication", "dataModel", { name: "Authentication", properties: { accelerated: inst === "prod" } }),
        x(`es/brute_${inst}`, "correlationSearch", { properties: { mitreAttack: ["T1110"] } }),
        x("es/ps", "correlationSearch", { properties: { mitreAttack: ["T1059"] }, lineage: { unresolved: ["dataModel:Endpoint"] } }),
      ];
    };
    const b: CatalogBundle = {
      ...bundle,
      instances: [{ id: "prod", name: "Prod", kind: "splunkEnterprise" }, { id: "dr", name: "DR", kind: "splunkEnterprise" }],
      entities: [...on("prod"), ...on("dr")],
      edges: ["prod", "dr"].map((i) => ({ from: `${i}:correlationSearch:es/brute_${i}`, to: `${i}:dataModel:cim/Authentication`, type: "reads" as const })),
    };
    const two = new Catalog(b);
    const models = dataModelCoverage(two, coverage(two, attack).detections);
    expect(models.map((m) => [m.name, m.instance, m.entity?.id, m.accelerated, m.detections.map((d) => d.entity.id)])).toEqual([
      ["Authentication (DR)", "dr", "dr:dataModel:cim/Authentication", false, ["dr:correlationSearch:es/brute_dr"]],
      ["Authentication (Prod)", "prod", "prod:dataModel:cim/Authentication", true, ["prod:correlationSearch:es/brute_prod"]],
      ["Endpoint (DR)", "dr", undefined, false, ["dr:correlationSearch:es/ps"]],
      ["Endpoint (Prod)", "prod", undefined, false, ["prod:correlationSearch:es/ps"]],
    ]);
    expect(models.map((m) => m.model)).toEqual(["Authentication", "Authentication", "Endpoint", "Endpoint"]);
    expect(new Set(models.map((m) => m.name)).size).toBe(models.length); // the page keys rows by name
  });
});

describe("loadAttack", () => {
  afterEach(() => { vi.unstubAllGlobals(); resetAttackCache(); });
  it("fetches once and shares the result", async () => {
    const fetch = vi.fn(async () => new Response(JSON.stringify(attack), { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    const [a, b] = await Promise.all([loadAttack(), loadAttack()]);
    expect(await loadAttack()).toBe(a);
    expect(b).toBe(a);
    expect(fetch).toHaveBeenCalledTimes(1);
  });
  it("forgets a failed load, so the next visit tries again", async () => {
    const fetch = vi.fn(async () => new Response("", { status: 503 }));
    vi.stubGlobal("fetch", fetch);
    await expect(loadAttack()).rejects.toThrow("HTTP 503");
    fetch.mockImplementation(async () => new Response(JSON.stringify(attack), { status: 200 }));
    expect((await loadAttack()).attribution).toBe("test");
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});

describe("detection status evidence", () => {
  const mk = (ents: Entity[], edges: CatalogBundle["edges"]) => new Catalog({
    schemaVersion: "0.1.2", generatedAt: "2026-06-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }], entities: ents, edges,
  } as CatalogBundle);
  it("does not see data behind an index measured empty", () => {
    const rule = det("rule", [], { properties: { mitreAttack: [] } });
    const incident = det("incident", ["T1110"]);
    const c = mk([
      e("i:index:auth", "index", { properties: { observed: { totalEventCount: 10 } } }),
      e("i:index:risk", "index", { properties: { observed: { totalEventCount: 0 } } }),
      rule, incident,
    ], [
      { from: "i:index:auth", to: rule.id, type: "feeds" },
      { from: rule.id, to: "i:index:risk", type: "writes" },
      { from: "i:index:risk", to: incident.id, type: "feeds" },
    ]);
    expect(detectionStatus(c, incident).state).toBe("noData");
    expect(detectionStatus(c, rule).state).toBe("ready");
  });
  it("lists every blocker, flags usage that disagrees, and knows suppressions", () => {
    const fired = det("fired", ["T1110"], { lineage: { unresolved: ["dataModel:Endpoint"] }, usage: { alertFires: 1500, lastFired: "2026-05-31T10:00:00Z" } } as Partial<Entity>);
    const off = det("off", ["T1110"], { disabled: true, lineage: { unresolved: ["macro:m"] } } as Partial<Entity>);
    const hushed = det("hushed", ["T1110"]);
    const sup = e("i:esSuppression:quiet", "esSuppression", { properties: { detections: ["hushed"], wholeDetection: true, end: "2026-07-01T00:00:00Z" } });
    const c = mk([e("i:index:auth", "index", { properties: { observed: { totalEventCount: 10 } } }), fired, off, hushed, sup],
      [{ from: "i:index:auth", to: fired.id, type: "feeds" }, { from: "i:index:auth", to: off.id, type: "feeds" }, { from: "i:index:auth", to: hushed.id, type: "feeds" }]);
    const f = detectionStatus(c, fired);
    expect(f.state).toBe("conflict");
    expect(f.fired).toBe(1500);
    expect(f.lastFired).toBe("2026-05-31T10:00:00Z");
    expect(detectionStatus(c, off).blockers.map((b) => b.state)).toEqual(["disabled", "broken"]);
    const h = detectionStatus(c, hushed);
    expect(h.state).toBe("muted");
    expect(h.mutedBy[0].entity.id).toBe(sup.id);
  });
});
