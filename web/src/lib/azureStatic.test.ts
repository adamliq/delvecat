import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { AZURE_CATEGORY, AZURE_GROUP, AZURE_HUB, AZURE_KIND, AZURE_RTYPE, fetchStaticAzure, parseDiagnosticSettings, withAzureSettings } from "./azureDiagnostics";
import { demoBundle } from "./demoCatalog.testutil";

const DEMO = readFileSync(new URL("../../../ingestion/tests/fixtures/azure-diagnostics.json", import.meta.url), "utf8");
const respond = (body: string, ok = true) => async () => ({ ok, text: async () => body }) as Response;

describe("Azure diagnostic settings next to a published catalog", () => {
  it("reads them as an import would", async () => {
    const got = await fetchStaticAzure("https://x.test/catalog/catalog.json", "2026-12-01T00:00:00Z", respond(DEMO));
    expect(got.map((s) => s.name)).toEqual(["entra-to-splunk", "kv-audit", "activity-to-splunk", "nsg-to-splunk", "blob-to-law", "sql-audit"]);
    expect(got.every((s) => s.at === "2026-12-01T00:00:00Z")).toBe(true);
    // The subscription is never kept.
    expect(JSON.stringify(got)).not.toContain("00000000-0000");
  });

  it("has none without the file, on a page answered with HTML, or with a key in it", async () => {
    expect(await fetchStaticAzure("catalog.json", "t", respond("", false))).toEqual([]);
    expect(await fetchStaticAzure("catalog.json", "t", respond("<!doctype html>"))).toEqual([]);
    expect(await fetchStaticAzure("catalog.json", "t", respond(DEMO.replace("splunk-send", "x;SharedAccessKey=abc")))).toEqual([]);
  });

  it("gives the demo every Azure diagnostic type, the sign-ins hub read by its input", () => {
    const { settings } = parseDiagnosticSettings(DEMO);
    const b = withAzureSettings(demoBundle(), settings.map((s) => ({ ...s, at: "t" })));
    const types = new Set(b.entities.map((e) => e.type));
    for (const t of [AZURE_KIND, AZURE_CATEGORY, AZURE_HUB, AZURE_GROUP, AZURE_RTYPE]) expect(types, t).toContain(t);
    const hub = b.entities.find((e) => e.type === AZURE_HUB && e.name.includes("aad-signins"));
    expect(hub).toBeDefined();
    expect(b.edges.some((x) => x.to === hub!.id && x.type === "reads")).toBe(true);
  });
});
