import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { age, choices, counts, evidence, exposureRows, filterRows, stackCoverage } from "./restExposure";
import { toCsv } from "./health";

const demo = demoBundle();
// The search head's stack (the demo's staging stack has the same routes).
const bundle = { ...demo, instances: demo.instances.filter((i) => i.id !== "acme-stg"), entities: demo.entities.filter((e) => e.instance !== "acme-stg") } as CatalogBundle;

describe("REST exposure views", () => {
  it("lists one row per relationship and one per unmatched record, a match once", () => {
    const rows = exposureRows(bundle);
    const summary = rows.map((r) => [r.restStanza ?? "", r.path ?? "", r.webStanza ?? "", r.status, r.methods.join(",")]).sort();
    expect(summary).toEqual([
      ["", "", "expose:asset_detail", "noRestDefinition", "GET,POST"],
      ["", "", "expose:builtin_messages", "noRestDefinition", "GET"],
      ["admin:catalogue", "example/assets", "expose:asset_collection", "exact", "GET"],
      ["admin:search", "saved-searches", "", "noWebMatch", ""],
      ["eai:conf-web", "", "", "indeterminate", ""],
      ["script:catalogue_status", "catalogue/status", "expose:status_any_app", "wildcard", "GET,POST"],
    ]);
    const status = rows.find((r) => r.restStanza === "script:catalogue_status")!;
    expect(status.crossApp).toBe(true);
    expect(status.restApp).toBe("catalogue_app");
    expect(status.webApp).toBe("other_app");
    expect(status.coverage).toBe("restmap.conf complete · web.conf complete");
    const admin = rows.find((r) => r.restStanza === "admin:catalogue")!;
    expect(admin.handler?.stanza).toBe("admin_external:assets");
    expect(admin.handler?.id).toMatch(/restDefinition:catalogue_app\/admin_external:assets$/);
  });

  it("filters by stack, either app, method and match status, and counts apart", () => {
    const rows = exposureRows(bundle);
    expect(filterRows(rows, { app: "other_app" }).map((r) => r.restStanza)).toEqual(["script:catalogue_status"]);
    expect(filterRows(rows, { method: "POST" }).map((r) => r.webStanza).sort()).toEqual(["expose:asset_detail", "expose:status_any_app"]);
    expect(filterRows(rows, { status: "noWebMatch" })).toHaveLength(1);
    expect(filterRows(rows, { stack: "acme-ds" })).toEqual([]);
    expect(counts(rows)).toEqual({ definitions: 4, rules: 4, relationships: 6, matches: 2 });
    const c = choices(rows);
    expect(c.apps).toEqual(["catalogue_app", "other_app", "system"]);
    expect(c.methods).toEqual(["GET", "POST"]);
    expect(c.stacks.map(([id]) => id)).toEqual(["acme"]);
  });

  it("reports each stack's collection result", () => {
    const [cov] = stackCoverage(bundle);
    expect(cov.stack).toBe("acme");
    expect(cov.carried).toBe(false);
    expect(cov.sources.restmap).toMatchObject({ status: "complete", rows: 5, pages: 1 });
    expect(cov.sources.web).toMatchObject({ status: "complete", rows: 4 });
    expect(stackCoverage({ instances: [{ id: "x", name: "x", kind: "splunkEnterprise" }] } as CatalogBundle)).toEqual([]);
  });

  it("keeps source evidence for the filtered rows, without the relationship lists", () => {
    const rows = filterRows(exposureRows(bundle), { status: "exact" });
    const ev = evidence(bundle, rows) as { rows: Record<string, unknown>[]; coverage: unknown[] };
    expect(ev.rows).toHaveLength(1);
    const rest = ev.rows[0].rest as { properties: Record<string, unknown> };
    expect(rest.properties.members).toBe("assets");
    expect(rest.properties).not.toHaveProperty("exposure");
    expect((ev.rows[0].web as { properties: Record<string, unknown> }).properties.pattern).toBe("example/assets");
    expect((ev.rows[0].handlerRecord as { properties: Record<string, unknown> }).properties.handlerfile).toBe("assets.py");
    expect(ev.coverage).toHaveLength(1);
    // CSV cells are quoted and formula-safe.
    expect(toCsv([["=cmd", "a,b"]])).toBe("\"'=cmd\",\"a,b\"\n");
  });

  it("says how old a snapshot is", () => {
    const now = Date.parse("2026-12-07T12:00:00Z");
    expect(age("2026-12-07T11:30:00Z", now)).toBe("30 minutes");
    expect(age("2026-12-07T09:00:00Z", now)).toBe("3 hours");
    expect(age("2026-12-01T12:00:00Z", now)).toBe("6 days");
    expect(age(undefined, now)).toBe("unknown");
  });
});
