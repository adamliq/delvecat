import { describe, expect, it } from "vitest";
import type { CatalogBundle, Edge, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { detectionStatus } from "./coverage";

const e = (id: string, type: Entity["type"], extra: Partial<Entity> = {}): Entity => ({
  id, type, name: id.split(":").pop()!, product: "splunk", instance: "i", ...extra,
});
const failing = { status: "critical" as const, checks: [{ check: "failed", status: "critical" as const, message: "Every run failed" }] };
const cat = (entities: Entity[], edges: Edge[]) => new Catalog({
  schemaVersion: "0.1.2", generatedAt: "2026-03-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }], entities, edges,
} as CatalogBundle);

describe("detection evidence", () => {
  it("a firing weeks ago does not contradict a failure today", () => {
    const old = e("i:correlationSearch:old", "correlationSearch", { health: failing, usage: { alertFires: 3, lastFired: "2026-02-05T00:00:00Z" } });
    const fresh = e("i:correlationSearch:fresh", "correlationSearch", { health: failing, usage: { alertFires: 3, lastFired: "2026-02-28T20:00:00Z" } });
    const idx = e("i:index:auth", "index", { properties: { observed: { totalEventCount: 5 } } });
    const c = cat([old, fresh, idx], [{ from: old.id, to: idx.id, type: "reads" }, { from: fresh.id, to: idx.id, type: "reads" }]);
    expect(detectionStatus(c, old).state).toBe("failing");
    expect(detectionStatus(c, fresh).state).toBe("conflict");
  });

  it("looks past an index defined empty on a search head, but not past one searches write", () => {
    const st = e("i:sourcetype:wineventlog", "sourcetype", { properties: { observed: { eventCount: 50 } } });
    const local = e("i:index:win", "index", { properties: { observed: { totalEventCount: 0 } } });
    const risk = e("i:index:risk", "index", { properties: { observed: { totalEventCount: 0 } } });
    const rule = e("i:correlationSearch:rule", "correlationSearch");
    const onWin = e("i:correlationSearch:win", "correlationSearch");
    const onRisk = e("i:correlationSearch:risk", "correlationSearch");
    const c = cat([st, local, risk, rule, onWin, onRisk], [
      { from: st.id, to: local.id, type: "feeds" },
      { from: onWin.id, to: local.id, type: "reads" },
      { from: rule.id, to: st.id, type: "reads" },
      { from: rule.id, to: risk.id, type: "writes" },
      { from: onRisk.id, to: risk.id, type: "reads" },
    ]);
    expect(detectionStatus(c, onWin).state).toBe("ready");
    expect(detectionStatus(c, onRisk).state).toBe("noData");
  });
});

describe("per-type counts", () => {
  it("countOfType agrees with a filtered edge list both ways", () => {
    const f = e("i:field:user", "field");
    const a = e("i:savedSearch:a", "savedSearch"), b = e("i:savedSearch:b", "savedSearch");
    const c = cat([f, a, b], [
      { from: a.id, to: f.id, type: "readsField" }, { from: b.id, to: f.id, type: "readsField" }, { from: a.id, to: f.id, type: "uses" },
    ]);
    expect(c.countOfType(f.id, false, "readsField")).toBe(2);
    expect(c.countOfType(f.id, false, "uses")).toBe(1);
    expect(c.countOfType(a.id, true, "readsField")).toBe(1);
    expect(c.countOfType(f.id, true, "readsField")).toBe(0);
    expect(c.countOfType("missing", false, "reads")).toBe(0);
  });
});

describe("pass 2 review", () => {
  it("a recent risk event contradicts a failing risk rule", () => {
    const r = e("i:correlationSearch:r", "correlationSearch", { health: failing, usage: { riskEvents: 500, lastRisk: "2026-02-28T12:00:00Z" } });
    const idx = e("i:index:auth", "index", { properties: { observed: { totalEventCount: 5 } } });
    expect(detectionStatus(cat([r, idx], [{ from: r.id, to: idx.id, type: "reads" }]), r).state).toBe("conflict");
  });

  it("an empty index is not filled by its sourcetype's events in another index", () => {
    const st = e("i:sourcetype:wineventlog", "sourcetype", { properties: { observed: { eventCount: 50, eventsByIndex: { wineventlog_old: 50 } } } });
    const win = e("i:index:win", "index", { properties: { observed: { totalEventCount: 0 } } });
    const d = e("i:correlationSearch:d", "correlationSearch");
    const c = cat([st, win, d], [{ from: d.id, to: win.id, type: "reads" }, { from: st.id, to: win.id, type: "feeds" }]);
    expect(detectionStatus(c, d).state).not.toBe("ready");
  });
});
