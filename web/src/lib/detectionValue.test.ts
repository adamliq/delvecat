import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { detectionFeeds, detectionValue, workingDetectionsFed } from "./detectionValue";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { CatalogCtx } from "./CatalogContext";
import { DataSizePage } from "../pages/DataSizePage";
import { DetectionValuePanel } from "../components/DetectionValuePanel";

const e = (id: string, type: Entity["type"], extra: Partial<Entity> = {}): Entity => ({
  id, type, name: id.split(":").pop()!.split("/").pop()!, product: "splunk", instance: "i", ...extra,
});
const det = (name: string, mitre: string[], extra: Partial<Entity> = {}) =>
  e(`i:correlationSearch:es/${name}`, "correlationSearch", { properties: { mitreAttack: mitre }, ...extra });

const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
  entities: [
    e("i:index:auth", "index", { properties: { observed: { totalEventCount: 10 } } }),
    e("i:index:edr", "index", { properties: { observed: { totalEventCount: 10 } } }),
    e("i:sourcetype:linux_secure", "sourcetype", { properties: { observed: { eventCount: 10 } } }),
    e("i:host:web01", "host"),
    det("brute", ["T1110.001"]),
    det("brute2", ["T1110"]),
    det("dump", ["T1003"]),
    det("off", ["T1059"], { disabled: true }),
  ],
  edges: [
    { from: "i:host:web01", to: "i:sourcetype:linux_secure", type: "feeds" },
    { from: "i:sourcetype:linux_secure", to: "i:index:auth", type: "feeds" },
    { from: "i:correlationSearch:es/brute", to: "i:index:auth", type: "reads" },
    { from: "i:correlationSearch:es/brute2", to: "i:index:edr", type: "reads" },
    { from: "i:correlationSearch:es/dump", to: "i:index:auth", type: "reads" },
    { from: "i:correlationSearch:es/off", to: "i:index:auth", type: "reads" },
  ],
};
const c = new Catalog(bundle);

describe("detection value of a data source", () => {
  it("maps each index and sourcetype to the detections reading its data", () => {
    const m = detectionFeeds(c);
    expect([...m.get("i:index:auth")!].sort()).toEqual(["i:correlationSearch:es/brute", "i:correlationSearch:es/dump", "i:correlationSearch:es/off"]);
    expect([...m.get("i:sourcetype:linux_secure")!].length).toBe(3);
    // The walk stops at hosts: they are found by walking down from one host.
    expect(m.has("i:host:web01")).toBe(false);
    expect(workingDetectionsFed(c, "i:index:auth")).toBe(2);
  });

  it("lists working detections first and the techniques nothing else covers", () => {
    const v = detectionValue(c, c.byId.get("i:index:auth")!);
    expect(v.detections.map((d) => d.entity.name)).toEqual(["brute", "dump", "off"]);
    expect(v.techniques).toEqual(["T1003", "T1110"]);
    // T1110 is also covered by brute2 on another index; T1003 only through this one. The
    // disabled detection's technique is not counted.
    expect(v.onlyHere).toEqual(["T1003"]);
  });

  it("finds a host's detections downstream of it", () => {
    const v = detectionValue(c, c.byId.get("i:host:web01")!);
    expect(v.detections.map((d) => d.entity.name).sort()).toEqual(["brute", "dump", "off"]);
  });

  it("works on the demo catalog: its Windows security data feeds detections", () => {
    const demo = new Catalog(demoBundle());
    const st = demo.byId.get("acme:sourcetype:WinEventLog:Security")!;
    const v = detectionValue(demo, st);
    expect(v.detections.length).toBeGreaterThan(0);
    expect(v.techniques.length).toBeGreaterThan(0);
  });

  it("shows a Detection value panel on the source's page, and Data size says what an index feeds", () => {
    const demo = new Catalog(demoBundle());
    const st = demo.byId.get("acme:sourcetype:WinEventLog:Security")!;
    const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
    const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
    const draw = (el: ReturnType<typeof createElement>, path = "/") => renderToStaticMarkup(createElement(CatalogCtx.Provider, { value: ctx }, createElement(MemoryRouter, { initialEntries: [path] }, el)));
    const html = draw(createElement(DetectionValuePanel, { catalog: demo, entity: st }));
    expect(html).toContain("<h2>Detection value</h2>");
    expect(html).toContain("/coverage?technique=T1078");
    expect(html).toContain("Download CSV");
    // A role, say, has none.
    const role = demo.ofType("role")[0];
    expect(draw(createElement(DetectionValuePanel, { catalog: demo, entity: role }))).toBe("");
    const size = draw(createElement(DataSizePage), "/datasize?in=acme%3Aindex%3Awineventlog");
    expect(size).toContain("Detections fed");
    expect(size).toMatch(/Feeds \d+ detections? that can fire/);
  });
});
