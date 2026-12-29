import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { alertSeries, daysAgo, problemSeries } from "./healthSeries";
import * as healthView from "./healthView";
import { rsyslogOwnKeys } from "./rsyslogKeys";
import { rsyslogOwnKeys as fromPanel } from "../components/RsyslogPanel";
import * as overlays from "./catalogOverlays";
import type { Entity } from "../generated/catalog";

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
/** The modules a file imports at load time (not `import type`, not `import()`). */
const staticImports = (text: string) =>
  [...text.matchAll(/^\s*import\s+(?!type\b)(?:[^'";]*?\sfrom\s+)?["']([^"']+)["']/gm)].map((m) => m[1]);

describe("the first screen's code", () => {
  it("loads the rsyslog and pipeline panels only on their pages", () => {
    const imports = staticImports(source("../pages/EntityPage.tsx"));
    expect(imports).not.toContain("../components/RsyslogPanel");
    expect(imports).not.toContain("../components/PipelineDetailPanel");
    expect(imports).toContain("../lib/rsyslogKeys");
  });

  it("leaves the advice chunk (healthView) and the overlays to a later import()", () => {
    const ctx = source("./CatalogContext.tsx");
    const imports = staticImports(ctx);
    for (const m of ["./healthView", "./azureSubscriptions", "./allowlistEntities", "./cloudAllowlist", "./ingestPipelines", "./catalogOverlays"]) {
      expect(imports, m).not.toContain(m);
    }
    expect(ctx).toContain('import("./healthView")');
    expect(ctx).toContain('import("./catalogOverlays")');
    expect(staticImports(source("../pages/Home.tsx"))).not.toContain("../lib/healthView");
    expect(staticImports(source("../components/UsagePanel.tsx"))).not.toContain("../lib/healthView");
  });

  it("keeps the overlay functions CatalogContext asks for", () => {
    for (const name of ["azureSignature", "azureStore", "fetchStaticAzure", "withAzureSettings", "tenantSignature", "tenantStore", "withTenantNames",
      "subscriptionSignature", "subscriptionStore", "withSubscriptionNames", "allowlistSignature", "fetchStaticAllowlists", "withAllowlists",
      "allowlistStore", "noteStore", "fetchStaticPipelines", "pipelineSignature", "pipelineStore", "withIngestPipelines"]) {
      expect(typeof (overlays as Record<string, unknown>)[name], name).toBe("function");
    }
  });
});

describe("the small modules split out", () => {
  it("give the same answers as before, from both places", () => {
    expect(healthView.daysAgo).toBe(daysAgo);
    expect(healthView.alertSeries).toBe(alertSeries);
    expect(healthView.problemSeries).toBe(problemSeries);
    expect(fromPanel).toBe(rsyslogOwnKeys);
    expect(daysAgo("2026-11-19T23:00:00", new Date("2026-11-20T01:00:00"))).toBe(1);
    const e = { usage: { alertDaily: { start: "2026-11-01", counts: [1, 2, 3] }, scheduler: { daily: { start: "2026-11-01", problems: [0] } } } } as unknown as Entity;
    expect(alertSeries(e)).toEqual({ start: "2026-11-01", counts: [1, 2, 3] });
    expect(problemSeries(e)).toBeNull(); // one day is not a series
    expect(rsyslogOwnKeys("rsyslogConfig")?.has("rulesets")).toBe(true);
    expect(rsyslogOwnKeys("index")).toBeUndefined();
  });
});
