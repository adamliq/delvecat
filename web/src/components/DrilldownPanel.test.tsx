import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { DrilldownPanel } from "./DrilldownPanel";

const catalog = new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
  entities: [
    {
      id: "s:correlationSearch:SA/Rule", instance: "s", type: "correlationSearch", name: "Rule", product: "splunk",
      properties: {
        createsNotable: true,
        drilldowns: [
          { name: "Device LDAP Search", search: "| savedsearch device_ldap_drilldown host=$host$" },
          { name: "Old", search: "index=gone", disabled: true },
        ],
        nextStepActions: ["ping", "nbtstat"],
        nextSteps: "1. [[action|ping]]: Ping the host\n2. [[action|nbtstat]] then escalate",
        artifactFields: { identity: ["src_user"] },
      },
    },
    { id: "s:adaptiveResponseAction:SA/ping", instance: "s", type: "adaptiveResponseAction", name: "ping", displayName: "Ping", product: "splunk" },
  ],
  edges: [],
} as unknown as CatalogBundle);

describe("DrilldownPanel", () => {
  const h = renderToStaticMarkup(<MemoryRouter><DrilldownPanel catalog={catalog} entity={catalog.byId.get("s:correlationSearch:SA/Rule")!} /></MemoryRouter>);
  const text = h.replace(/<[^>]+>/g, "");
  it("shows the next-step text with its actions linked", () => {
    expect(text).toContain("Next steps");
    expect(text).toContain("1. Ping: Ping the host");
    expect(text).toContain("2. nbtstat then escalate");
    expect(h).toMatch(/<a [^>]*href="[^"]*adaptiveResponseAction[^"]*ping"[^>]*>Ping<\/a><span>: Ping the host/);
    expect(h).toContain("<code>nbtstat</code>");
  });
  it("names the drilldowns, marks a disabled one, and lists artifacts", () => {
    expect(text).toContain("Device LDAP Search");
    expect(text).toContain("Old · disabled (not offered to the analyst)");
    expect(text).toContain("identity: src_user");
  });
});
