import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { accelerationRows, accelerationTotals, sortAccelRows } from "./acceleration";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";

const demo = new Catalog(demoBundle());
const row = (rows: ReturnType<typeof accelerationRows>, id: string) => rows.find((r) => r.entity.id === id)!;

describe("data model acceleration (demo catalog)", () => {
  const rows = accelerationRows(demo);

  it("has a row per data model with its acceleration settings and summary", () => {
    expect(rows).toHaveLength(demo.ofType("dataModel").length);
    const web = row(rows, "acme:dataModel:acme_web/Acme_Web");
    expect(web.accelerated).toBe(true);
    expect(web.earliest).toBe("-30d");
    expect(web.cron).toBe("*/5 * * * *");
    expect(web.summary?.sizeMB).toBe(500);
    expect(web.summary?.completePercent).toBe(98);
    expect(web.readers.length).toBeGreaterThan(0);
    expect(web.problem).toBeUndefined();
  });

  it("flags a model read with summariesonly that is not accelerated", () => {
    const auth = row(rows, "acme:dataModel:Splunk_SA_CIM/Authentication");
    expect(auth.accelerated).toBe(false);
    expect(auth.detections.map((d) => d.name)).toContain("ESCU - Brute Force Access Behavior Detected");
    expect(auth.detectionsSummariesOnly).toHaveLength(1);
    expect(auth.problem).toBe("needed");
    expect(row(rows, "acme:dataModel:SA-ThreatIntelligence/Risk").problem).toBe("needed");
  });

  it("flags a summary left on disk after acceleration was turned off", () => {
    const nt = row(rows, "acme:dataModel:Splunk_SA_CIM/Network_Traffic");
    expect(nt.summary?.sizeMB).toBe(2048);
    expect(nt.problem).toBe("leftover");
  });

  it("does not count disabled detections", () => {
    // Rare Outbound Port Traffic reads Network_Traffic, and is disabled on acme-stg only.
    expect(row(rows, "acme:dataModel:Splunk_SA_CIM/Network_Traffic").detections).toHaveLength(1);
    expect(row(rows, "acme-stg:dataModel:Splunk_SA_CIM/Network_Traffic").detections).toHaveLength(0);
  });

  it("totals and puts problems first", () => {
    const t = accelerationTotals(rows);
    expect(t.accelerated).toBe(2);
    expect(t.needed).toBe(4);
    expect(t.summaryMB).toBe(2 * (500 + 2048));
    expect(t.wastedMB).toBe(2 * 2048);
    const sorted = sortAccelRows(rows);
    expect(sorted[0].problem).toBe("needed");
    expect(sorted.at(-1)!.problem).toBeUndefined();
  });
});

describe("data model acceleration (small catalog)", () => {
  const ent = (id: string, type: string, extra: Partial<Entity> = {}) =>
    ({ id, type, name: id.split(":").pop(), product: "splunk", instance: "a", ...extra }) as unknown as Entity;
  const bundle = {
    schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }],
    entities: [
      ent("a:dataModel:Idle", "dataModel", { properties: { accelerated: true } }),
      ent("a:dataModel:Web", "dataModel", { properties: { accelerated: false } }),
      ent("a:accelerationSummary:DM_Idle", "accelerationSummary", { properties: { kind: "dataModel", dataModel: "Idle", sizeMB: 12 } }),
      // Names Web in summariesonly but has no reads edge (a macro hid it from the lineage).
      ent("a:savedSearch:Report", "savedSearch", { lineage: { summariesOnly: ["Web"] } } as Partial<Entity>),
      ent("a:savedSearch:Off", "savedSearch", { disabled: true, lineage: { summariesOnly: ["Idle"] } } as Partial<Entity>),
    ],
    edges: [{ from: "a:savedSearch:Off", to: "a:dataModel:Idle", type: "reads" }],
  } as unknown as CatalogBundle;
  const rows = accelerationRows(new Catalog(bundle));

  it("finds a summary by name and calls a model nothing enabled reads unused", () => {
    const idle = row(rows, "a:dataModel:Idle");
    expect(idle.summary?.sizeMB).toBe(12);
    expect(idle.readers).toHaveLength(0);
    expect(idle.problem).toBe("unused");
    expect(accelerationTotals(rows).wastedMB).toBe(12);
  });

  it("counts a summariesonly search without a lineage edge, detection or not", () => {
    const web = row(rows, "a:dataModel:Web");
    expect(web.summariesOnly.map((e) => e.name)).toEqual(["Report"]);
    expect(web.detections).toHaveLength(0);
    expect(web.problem).toBe("needed");
  });
});
